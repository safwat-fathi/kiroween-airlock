//go:build darwin

package journal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// This file runs the Diff_Tool. It is the only file of the package that imports os/exec.
//
// The tool is run by its absolute path, with the arguments -u -L old -L new and the paths of two Diff_Temp_Files in the
// Session_Dir. No project path and no byte of a project name reaches the tool: the two sides go in through files that
// the Journal creates (Requirement 20 criteria 1 to 3, 5, 15).

// diffToolPath is the Diff_Tool. It is the one package variable that a test may replace, to run a stand-in script.
var diffToolPath = "/usr/bin/diff"

const (
	diffSideCap      = 16 << 20 // the most bytes of one side that Diff compares (Decision D-8)
	diffOutputCap    = 1 << 20  // the most bytes of diff text that one item keeps
	diffRunTimeout   = 60 * time.Second
	diffTotalTimeout = 300 * time.Second // the most time one Diff call spends in the tool
	diffWaitDelay    = 2 * time.Second   // how long Wait lets a killed tool's pipe drain before it closes it
)

// diffLimits holds the timeouts of a Diff call. A zero field means the default. Journal.diffLimits is zero except in a
// test, which sets it to shorten a timeout.
type diffLimits struct {
	perRun time.Duration
	total  time.Duration
}

// diffOutcome is the result of one comparison.
//
// reason is non-empty when the entry was not compared (a side over the cap, a timeout, an exhausted budget, a tool
// that failed). err is set when the failure is one that Diff joins into its error: a start failure or an exit status of
// 2 or more. text and truncated are the tool's output, valid when reason is empty.
type diffOutcome struct {
	text      string
	truncated bool
	reason    string
	err       error
}

// diffRunner runs the Diff_Tool for one Diff call and keeps that call's time budget.
type diffRunner struct {
	dir    string // the Session_Dir as an absolute path, where the Diff_Temp_Files are made
	perRun time.Duration
	total  time.Duration
	spent  time.Duration
}

func newDiffRunner(dir string, lim diffLimits) *diffRunner {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs // the tool is given absolute paths, so its working directory does not matter
	}
	r := &diffRunner{dir: dir, perRun: lim.perRun, total: lim.total}
	if r.perRun <= 0 {
		r.perRun = diffRunTimeout
	}
	if r.total <= 0 {
		r.total = diffTotalTimeout
	}
	return r
}

// compare writes old and new into two Diff_Temp_Files, runs the tool on them and returns its output. A nil reader is an
// empty side. A side over diffSideCap is not compared and the tool is not run: compare reads at most diffSideCap+1
// bytes of a side to decide. Both files are removed before compare returns, on every path.
func (r *diffRunner) compare(ctx context.Context, oldSide, newSide io.Reader) (out diffOutcome) {
	if r.spent >= r.total {
		return diffOutcome{reason: "diff time budget used"}
	}
	fileA, err := r.tempFile()
	if err != nil {
		return diffOutcome{reason: "cannot make a temporary file", err: err}
	}
	defer fileA.discard()
	fileB, err := r.tempFile()
	if err != nil {
		return diffOutcome{reason: "cannot make a temporary file", err: err}
	}
	defer fileB.discard()

	for _, side := range []struct {
		name string
		src  io.Reader
		dst  *diffTemp
	}{{"old", oldSide, fileA}, {"new", newSide, fileB}} {
		tooBig, err := side.dst.fill(side.src)
		if err != nil {
			return diffOutcome{reason: "cannot read the " + side.name + " side", err: err}
		}
		if tooBig {
			return diffOutcome{reason: fmt.Sprintf("the %s side is larger than %d bytes", side.name, diffSideCap)}
		}
	}
	return r.run(ctx, fileA.path, fileB.path)
}

// diffTemp is a Diff_Temp_File: a file made with O_EXCL and mode 0600 in the Session_Dir.
type diffTemp struct {
	f    *os.File
	path string
}

// tempFile makes a Diff_Temp_File. os.CreateTemp opens with O_RDWR, O_CREATE and O_EXCL and mode 0600, and the name
// is diff- followed by random digits, which no guest chooses.
func (r *diffRunner) tempFile() (*diffTemp, error) {
	// airlock:allow-host-fs a Diff_Temp_File is a file inside the Session_Dir, which is outside the project
	f, err := os.CreateTemp(r.dir, diffTempPrefix+"*")
	if err != nil {
		return nil, fmt.Errorf("journal: diff: create temporary file: %w", err)
	}
	return &diffTemp{f: f, path: f.Name()}, nil
}

// fill copies src into the file and closes it. It reports true, and keeps nothing it needs, when src holds more than
// diffSideCap bytes.
func (t *diffTemp) fill(src io.Reader) (tooBig bool, err error) {
	if src != nil {
		n, cerr := io.Copy(t.f, io.LimitReader(src, diffSideCap+1))
		if cerr != nil {
			return false, fmt.Errorf("journal: diff: copy into temporary file: %w", cerr)
		}
		if n > diffSideCap {
			return true, nil
		}
	}
	if err := t.f.Close(); err != nil {
		return false, fmt.Errorf("journal: diff: close temporary file: %w", err)
	}
	t.f = nil
	return false, nil
}

// discard closes the file when it is still open and removes it. Called by defer.
func (t *diffTemp) discard() {
	if t.f != nil {
		_ = t.f.Close()
	}
	// airlock:allow-host-fs a Diff_Temp_File is a file inside the Session_Dir, which is outside the project
	_ = os.Remove(t.path)
}

// run executes the tool on the two files and turns the result into an outcome. It charges the time it took to the
// budget.
func (r *diffRunner) run(ctx context.Context, fileA, fileB string) diffOutcome {
	limit := min(r.perRun, r.total-r.spent)
	rctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	out := &cappedWriter{max: diffOutputCap, stop: cancel}
	cmd := exec.CommandContext(rctx, diffToolPath, "-u", "-L", "old", "-L", "new", fileA, fileB)
	// cmd.Env is exactly LC_ALL=C: with Env set, os/exec adds no PWD, whatever Dir is.
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Dir = r.dir
	cmd.Stdin = nil  // the null device
	cmd.Stderr = nil // the null device: the error text never carries the tool's own words
	cmd.Stdout = out
	// exec kills the process when the context ends. WaitDelay closes the output pipe if a child of the tool still holds
	// it, so a stand-in that forks cannot keep Run waiting.
	cmd.WaitDelay = diffWaitDelay

	start := time.Now()
	runErr := cmd.Run()
	r.spent += time.Since(start)

	switch {
	case out.truncated:
		// The writer cancelled the run after it had the first diffOutputCap bytes, so the exit status is the kill.
		return diffOutcome{text: out.buf.String(), truncated: true}
	case errors.Is(rctx.Err(), context.DeadlineExceeded):
		return diffOutcome{reason: fmt.Sprintf("the diff tool ran longer than %s and was stopped", limit)}
	case runErr == nil:
		return diffOutcome{text: out.buf.String()}
	}
	var exit *exec.ExitError
	if errors.As(runErr, &exit) {
		switch code := exit.ExitCode(); {
		case code == 1:
			return diffOutcome{text: out.buf.String()}
		case code >= 2:
			return diffOutcome{
				reason: fmt.Sprintf("the diff tool exited with status %d", code),
				err:    fmt.Errorf("journal: diff: the diff tool exited with status %d", code),
			}
		default:
			return diffOutcome{
				reason: "the diff tool was stopped by a signal",
				err:    errors.New("journal: diff: the diff tool was stopped by a signal"),
			}
		}
	}
	return diffOutcome{
		reason: "the diff tool could not be run",
		err:    fmt.Errorf("journal: diff: the diff tool could not be run: %w", runErr),
	}
}

// cappedWriter keeps the first max bytes written to it. The first write that goes past max sets truncated and calls
// stop, which ends the run. Write never returns an error, so the tool is not blocked on a closed pipe before it is
// killed.
type cappedWriter struct {
	buf       bytes.Buffer
	max       int
	truncated bool
	stop      func()
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); len(p) > room {
		w.buf.Write(p[:room])
		if !w.truncated {
			w.truncated = true
			w.stop()
		}
		return len(p), nil
	}
	w.buf.Write(p)
	return len(p), nil
}
