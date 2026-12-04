//go:build darwin

package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Tests of the Diff_Tool runner (task 11.6). They run the runner with stand-in tools and, once, the real /usr/bin/diff.
//
// The stand-in is this test binary. diffToolPath is set to os.Executable(), and the init function below turns the binary
// into the tool when its arguments are the five that the runner always passes. The first line of the old side, which the
// runner copies into the first Diff_Temp_File, says what the stand-in does:
//
//	record <file> [exit2|sleep]
//	                   write what the tool saw (arguments, environment, standard input, both files) to <file>, then exit
//	                   1, exit 2 or sleep for 30 seconds
//	exit <n>           print to both streams and exit with status n
//	out <bytes> <sec>  write that many bytes to standard output, then sleep that many seconds, then exit 1
//	sleep <sec>        sleep, then exit 1
//
// An old side without a directive makes the stand-in print a fixed diff and exit 1.
//
// A shell script would not do for the environment check: the shell adds PWD, SHLVL and _ to what it passes on.
//
// Criteria: 20.1 (TestDiffToolPathDefault), 20.2 and 20.5 (TestRunnerInvocation), 20.4 (every test: requireNoTemps),
// 20.6 (TestRunnerSideCap), 20.7 (TestRunnerOutputCap), 20.8 (TestRunnerTimeout), 20.9 (TestRunnerExitStatus,
// TestRunnerCannotStart), Decision D-8 (TestRunnerTotalBudget).

const standInStderr = "STAND-IN-STDERR-TEXT"

// standInRecord is what the stand-in writes in record mode.
type standInRecord struct {
	Args       []string
	Env        []string
	StdinIsNul bool
	A, B       string
	AMode      uint32
	BMode      uint32
}

func init() {
	a := os.Args
	if len(a) == 8 && slices.Equal(a[1:6], []string{"-u", "-L", "old", "-L", "new"}) {
		os.Exit(runStandIn(a))
	}
}

func runStandIn(args []string) int {
	fileA, fileB := args[6], args[7]
	data, err := os.ReadFile(fileA)
	if err != nil {
		return 3
	}
	line, _, _ := strings.Cut(string(data), "\n")
	f := strings.Fields(line)
	if len(f) < 2 {
		// No directive, as for an added file whose old side is empty: behave like a tool that found a difference.
		fmt.Print("--- old\n+++ new\n@@ stand-in @@\n")
		return 1
	}
	switch f[0] {
	case "record":
		var rec standInRecord
		rec.Args, rec.Env = args[1:], os.Environ()
		var in, null syscall.Stat_t
		if syscall.Fstat(0, &in) == nil && syscall.Stat("/dev/null", &null) == nil {
			rec.StdinIsNul = in.Rdev == null.Rdev && in.Mode&syscall.S_IFMT == syscall.S_IFCHR
		}
		rec.A = string(data)
		b, _ := os.ReadFile(fileB)
		rec.B = string(b)
		if st, err := os.Stat(fileA); err == nil {
			rec.AMode = uint32(st.Mode().Perm())
		}
		if st, err := os.Stat(fileB); err == nil {
			rec.BMode = uint32(st.Mode().Perm())
		}
		out, _ := json.Marshal(rec)
		if err := os.WriteFile(f[1], out, 0o600); err != nil {
			return 3
		}
		switch {
		case len(f) > 2 && f[2] == "exit2":
			return 2
		case len(f) > 2 && f[2] == "sleep":
			time.Sleep(30 * time.Second)
		}
		fmt.Print("--- old\n+++ new\n@@ recorded @@\n")
		return 1
	case "exit":
		n, _ := strconv.Atoi(f[1])
		fmt.Print("tool output")
		fmt.Fprint(os.Stderr, standInStderr)
		return n
	case "out":
		n, _ := strconv.Atoi(f[1])
		secs := 0
		if len(f) > 2 {
			secs, _ = strconv.Atoi(f[2])
		}
		chunk := bytes.Repeat([]byte("x"), 64<<10)
		for n > 0 {
			k := min(n, len(chunk))
			if _, err := os.Stdout.Write(chunk[:k]); err != nil {
				return 4
			}
			n -= k
		}
		time.Sleep(time.Duration(secs) * time.Second)
		return 1
	case "sleep":
		secs, _ := strconv.Atoi(f[1])
		time.Sleep(time.Duration(secs) * time.Second)
		return 1
	}
	return 3
}

// withStandIn sets diffToolPath to the test binary for the rest of the test.
func withStandIn(t testing.TB) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	withDiffTool(t, exe)
}

// withDiffTool sets diffToolPath to path for the rest of the test.
func withDiffTool(t testing.TB, path string) {
	t.Helper()
	prev := diffToolPath
	diffToolPath = path
	t.Cleanup(func() { diffToolPath = prev })
}

// requireNoTemps fails when the Session_Dir holds a diff-* file.
func requireNoTemps(t rapid.TB, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), diffTempPrefix) {
			t.Fatalf("Session_Dir still holds %s", e.Name())
		}
	}
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func TestDiffToolPathDefault(t *testing.T) {
	if diffToolPath != "/usr/bin/diff" {
		t.Fatalf("diffToolPath = %q, want /usr/bin/diff", diffToolPath)
	}
}

func TestRunnerInvocation(t *testing.T) {
	isolateEnv(t)
	withStandIn(t)
	dir := t.TempDir()
	rec := filepath.Join(t.TempDir(), "record.json")
	r := newDiffRunner(dir, diffLimits{})

	oldSide := "record " + rec + "\nold line\n"
	out := r.compare(context.Background(), strings.NewReader(oldSide), strings.NewReader("new bytes"))
	if out.reason != "" || out.err != nil {
		t.Fatalf("compare = %+v, want a comparison", out)
	}
	if out.text != "--- old\n+++ new\n@@ recorded @@\n" || out.truncated {
		t.Fatalf("text = %q truncated = %v", out.text, out.truncated)
	}
	raw, err := os.ReadFile(rec)
	if err != nil {
		t.Fatalf("the stand-in did not record: %v", err)
	}
	var got standInRecord
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}

	// The arguments are -u -L old -L new and two Diff_Temp_Files in the Session_Dir, and nothing else.
	if len(got.Args) != 7 || !slices.Equal(got.Args[:5], []string{"-u", "-L", "old", "-L", "new"}) {
		t.Fatalf("arguments = %q", got.Args)
	}
	absDir, _ := filepath.Abs(dir)
	for _, p := range got.Args[5:] {
		if filepath.Dir(p) != absDir || !strings.HasPrefix(filepath.Base(p), diffTempPrefix) || !filepath.IsAbs(p) {
			t.Fatalf("temporary file argument %q is not a diff-* file in %s", p, absDir)
		}
	}
	if got.Args[5] == got.Args[6] {
		t.Fatalf("the two sides share one file")
	}
	// Both files carry the bytes of their side, with mode 0600, when the tool runs.
	if got.A != oldSide || got.B != "new bytes" {
		t.Fatalf("the tool saw A=%q B=%q", got.A, got.B)
	}
	if got.AMode != 0o600 || got.BMode != 0o600 {
		t.Fatalf("temporary file modes %04o and %04o, want 0600", got.AMode, got.BMode)
	}
	// The environment is exactly LC_ALL=C; standard input is the null device.
	if !slices.Equal(got.Env, []string{"LC_ALL=C"}) {
		t.Fatalf("environment = %q, want exactly LC_ALL=C", got.Env)
	}
	if !got.StdinIsNul {
		t.Fatalf("standard input is not the null device")
	}
	requireNoTemps(t, dir)
}

func TestRunnerRealToolHeadersAndExitCodes(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	r := newDiffRunner(dir, diffLimits{})

	out := r.compare(context.Background(), strings.NewReader("one\ntwo\n"), strings.NewReader("one\n2\n"))
	if out.reason != "" || out.err != nil {
		t.Fatalf("compare = %+v", out)
	}
	if !strings.HasPrefix(out.text, "--- old\n+++ new\n@@") || !strings.Contains(out.text, "-two\n+2\n") {
		t.Fatalf("text = %q", out.text)
	}
	if strings.Contains(out.text, dir) || strings.Contains(out.text, diffTempPrefix) {
		t.Fatalf("the text names a temporary file: %q", out.text)
	}
	// Exit status 0: equal sides are a successful comparison with no text.
	out = r.compare(context.Background(), strings.NewReader("same"), strings.NewReader("same"))
	if out.reason != "" || out.err != nil || out.text != "" {
		t.Fatalf("equal sides: %+v", out)
	}
	// A nil side is empty.
	out = r.compare(context.Background(), nil, strings.NewReader("added\n"))
	if out.reason != "" || !strings.Contains(out.text, "+added\n") {
		t.Fatalf("against empty: %+v", out)
	}
	requireNoTemps(t, dir)
}

func TestRunnerExitStatus(t *testing.T) {
	isolateEnv(t)
	withStandIn(t)
	for _, code := range []int{0, 1} {
		t.Run(fmt.Sprintf("status %d is a comparison", code), func(t *testing.T) {
			dir := t.TempDir()
			r := newDiffRunner(dir, diffLimits{})
			out := r.compare(context.Background(), strings.NewReader(fmt.Sprintf("exit %d\n", code)), strings.NewReader("n"))
			if out.reason != "" || out.err != nil || out.text != "tool output" {
				t.Fatalf("compare = %+v", out)
			}
			requireNoTemps(t, dir)
		})
	}
	for _, code := range []int{2, 3, 255} {
		t.Run(fmt.Sprintf("status %d is not a comparison", code), func(t *testing.T) {
			dir := t.TempDir()
			r := newDiffRunner(dir, diffLimits{})
			out := r.compare(context.Background(), strings.NewReader(fmt.Sprintf("exit %d\n", code)), strings.NewReader("n"))
			if out.reason == "" || out.err == nil {
				t.Fatalf("compare = %+v, want a reason and an error", out)
			}
			want := fmt.Sprintf("status %d", code)
			if !strings.Contains(out.err.Error(), want) || !strings.Contains(out.reason, want) {
				t.Fatalf("reason %q and error %q do not state %q", out.reason, out.err, want)
			}
			if strings.Contains(out.err.Error(), standInStderr) || strings.Contains(out.reason, standInStderr) {
				t.Fatalf("the tool's stderr reached the text: %v", out.err)
			}
			requireNoTemps(t, dir)
		})
	}
}

func TestRunnerCannotStart(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	withDiffTool(t, filepath.Join(t.TempDir(), "no-such-tool"))
	r := newDiffRunner(dir, diffLimits{})
	out := r.compare(context.Background(), strings.NewReader("a"), strings.NewReader("b"))
	if out.reason == "" || out.err == nil {
		t.Fatalf("compare = %+v, want a reason and an error", out)
	}
	requireNoTemps(t, dir)

	// A path that exists but cannot run.
	notExec := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(notExec, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withDiffTool(t, notExec)
	out = r.compare(context.Background(), strings.NewReader("a"), strings.NewReader("b"))
	if out.reason == "" || out.err == nil {
		t.Fatalf("compare of a file that cannot run = %+v", out)
	}
	requireNoTemps(t, dir)
}

func TestRunnerOutputCap(t *testing.T) {
	isolateEnv(t)
	withStandIn(t)
	dir := t.TempDir()
	r := newDiffRunner(dir, diffLimits{})

	// More than the cap, then a long sleep: the runner must stop the tool, not wait for it.
	start := time.Now()
	out := r.compare(context.Background(), strings.NewReader("out 3000000 30\n"), strings.NewReader("n"))
	if time.Since(start) > 20*time.Second {
		t.Fatalf("the run took %v: the tool was not stopped at the cap", time.Since(start))
	}
	if out.reason != "" || out.err != nil || !out.truncated {
		t.Fatalf("compare = reason %q err %v truncated %v", out.reason, out.err, out.truncated)
	}
	if want := strings.Repeat("x", 1<<20); out.text != want {
		t.Fatalf("kept %d bytes, want the first %d", len(out.text), len(want))
	}
	requireNoTemps(t, dir)

	// Exactly the cap is not truncated.
	out = r.compare(context.Background(), strings.NewReader("out 1048576 0\n"), strings.NewReader("n"))
	if out.reason != "" || out.truncated || len(out.text) != 1<<20 {
		t.Fatalf("exactly the cap: reason %q truncated %v len %d", out.reason, out.truncated, len(out.text))
	}
	// One byte more is.
	out = r.compare(context.Background(), strings.NewReader("out 1048577 0\n"), strings.NewReader("n"))
	if !out.truncated || len(out.text) != 1<<20 {
		t.Fatalf("one over the cap: truncated %v len %d", out.truncated, len(out.text))
	}
	requireNoTemps(t, dir)
}

func TestRunnerTimeout(t *testing.T) {
	isolateEnv(t)
	withStandIn(t)
	dir := t.TempDir()
	r := newDiffRunner(dir, diffLimits{perRun: 300 * time.Millisecond})
	start := time.Now()
	out := r.compare(context.Background(), strings.NewReader("sleep 30\n"), strings.NewReader("n"))
	if time.Since(start) > 10*time.Second {
		t.Fatalf("the run took %v: the tool was not killed", time.Since(start))
	}
	if out.reason == "" || out.err != nil {
		t.Fatalf("compare = %+v, want a reason and no error", out)
	}
	if !strings.Contains(out.reason, "longer") {
		t.Fatalf("reason %q does not say the tool ran too long", out.reason)
	}
	requireNoTemps(t, dir)
}

func TestRunnerTotalBudget(t *testing.T) {
	isolateEnv(t)
	withStandIn(t)
	dir := t.TempDir()
	rec := filepath.Join(t.TempDir(), "record.json")
	r := newDiffRunner(dir, diffLimits{perRun: 30 * time.Second, total: 400 * time.Millisecond})

	// The first run is cut off by what is left of the total, not by the per-run limit.
	start := time.Now()
	first := r.compare(context.Background(), strings.NewReader("sleep 30\n"), strings.NewReader("n"))
	if time.Since(start) > 10*time.Second || first.reason == "" {
		t.Fatalf("first run: %v, %+v", time.Since(start), first)
	}
	// The second does not start the tool.
	start = time.Now()
	second := r.compare(context.Background(), strings.NewReader("record "+rec+"\n"), strings.NewReader("n"))
	if second.reason != "diff time budget used" || second.err != nil {
		t.Fatalf("second run = %+v, want the budget reason", second)
	}
	if _, err := os.Stat(rec); err == nil {
		t.Fatalf("the tool ran after the budget was used")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("the budget answer took %v", time.Since(start))
	}
	requireNoTemps(t, dir)
}

func TestRunnerSideCap(t *testing.T) {
	isolateEnv(t)
	withStandIn(t)
	dir := t.TempDir()
	rec := filepath.Join(t.TempDir(), "record.json")
	r := newDiffRunner(dir, diffLimits{})
	head := "record " + rec + "\n"

	// A side over the cap: not compared, and the tool never runs. At most cap+1 bytes are read to decide.
	for _, side := range []string{"old", "new"} {
		cr := &countingReader{r: io.LimitReader(zeroReader{}, 100<<20)}
		var oldR, newR io.Reader = strings.NewReader(head), strings.NewReader("n")
		if side == "old" {
			oldR = io.MultiReader(strings.NewReader(head), cr)
		} else {
			newR = cr
		}
		out := r.compare(context.Background(), oldR, newR)
		if out.reason == "" || !strings.Contains(out.reason, side) || out.err != nil {
			t.Fatalf("%s side over the cap: %+v", side, out)
		}
		if cr.n != diffSideCap+1 && cr.n != diffSideCap+1-int64(len(head)) {
			t.Fatalf("%s side: read %d bytes, want %d", side, cr.n, diffSideCap+1)
		}
		if _, err := os.Stat(rec); err == nil {
			t.Fatalf("the tool ran for a %s side over the cap", side)
		}
		requireNoTemps(t, dir)
	}

	// Exactly the cap is compared.
	const run = "exit 1\n"
	exact := io.MultiReader(strings.NewReader(run), io.LimitReader(zeroReader{}, int64(diffSideCap-len(run))))
	out := r.compare(context.Background(), exact, strings.NewReader("n"))
	if out.reason != "" || out.err != nil || out.text != "tool output" {
		t.Fatalf("a side of exactly the cap: %+v", out)
	}
	requireNoTemps(t, dir)
}

func TestRunnerTempFileFailures(t *testing.T) {
	isolateEnv(t)
	withStandIn(t)
	// A Session_Dir that is gone: no file can be made, and the answer is a reason and an error.
	missing := filepath.Join(t.TempDir(), "gone")
	r := newDiffRunner(missing, diffLimits{})
	out := r.compare(context.Background(), strings.NewReader("a"), strings.NewReader("b"))
	if out.reason == "" || out.err == nil {
		t.Fatalf("compare in a missing directory = %+v", out)
	}

	// A side whose reader fails: the error is returned and the files are removed.
	dir := t.TempDir()
	r = newDiffRunner(dir, diffLimits{})
	out = r.compare(context.Background(), failingReader{}, strings.NewReader("b"))
	if out.reason == "" || out.err == nil {
		t.Fatalf("compare with a failing reader = %+v", out)
	}
	requireNoTemps(t, dir)
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }
