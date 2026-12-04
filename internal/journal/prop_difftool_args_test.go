//go:build darwin

package journal

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Property 38 runs Diff over one modified file with a recording stand-in tool (see difftool_test.go) for each way a
// comparison can end, with project names chosen to be hostile to a tool that is called through a shell or an option
// parser: names that start with a dash, hold spaces, quotes, a newline, shell syntax or the words old, new and diff-.
//
//	success        the tool records its call and prints a diff
//	size cap       the new side is over 16 MiB: the tool must not run
//	timeout        the tool sleeps past a shortened per-run limit and is killed
//	start failure  the tool path does not exist
//	exit 2         the tool records its call and exits with status 2
//
// Whenever the tool ran, its arguments are exactly -u -L old -L new and two Diff_Temp_Files in the Session_Dir, and no
// argument is a project path or name. When Diff returns, the Session_Dir holds no diff-* file. The outcome fits the
// scenario: a comparison for success, a not-compared item otherwise, and an error exactly for a start failure and for
// exit 2. The property fails when a scenario was never drawn.

// recSeq numbers the record files of the stand-in, so no two checks share one.
var recSeq atomic.Int64

func TestProp38DiffToolIsInvokedWithNoGuestDataAndAlwaysCleanedUp(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	withStandIn(t)
	exe := diffToolPath
	outer := t.TempDir()
	recDir := t.TempDir()
	names := []string{"-rf", "--help", "-u", "a b", "x;y", "$(id)", "`id`", "*", "?", "é", "a\nb", "old", "new", "diff-1",
		"..a", ".hidden", "a\tb", "'q'", "\"dq\"", "a&b", "-L", "\\", "%s", "a\\nb"}
	scenarios := []string{"success", "sizeCap", "timeout", "startFailure", "exit2"}
	seen := map[string]int{}
	rapid.Check(t, func(rt *rapid.T) {
		fx := newOpsFixture(rt, outer)
		scenario := rapid.SampledFrom(scenarios).Draw(rt, "scenario")
		seen[scenario]++
		dirName := rapid.SampledFrom(names).Draw(rt, "dirName")
		fileName := rapid.SampledFrom(names).Draw(rt, "fileName")
		rel := dirName + "/" + fileName
		rec := filepath.Join(recDir, fmt.Sprintf("rec-%d.json", recSeq.Add(1)))

		then := ""
		switch scenario {
		case "timeout":
			then = " sleep"
		case "exit2":
			then = " exit2"
		}
		addFile(rt, fx.Project, rel, []byte("record "+rec+then+"\nbaseline\n"), 0o644)
		newBytes := "new bytes\n"
		if scenario == "sizeCap" {
			newBytes = strings.Repeat("y", diffSideCap+1)
		}
		must := func(what string, err error) {
			rt.Helper()
			if err != nil {
				rt.Fatalf("%s: %v", what, err)
			}
		}
		must("BeforeModify", fx.J.BeforeModify(rel))
		f, err := fx.Root.OpenFile(rel, os.O_WRONLY|os.O_TRUNC, 0)
		must("open", err)
		_, err = f.WriteString(newBytes)
		must("write", err)
		must("close", f.Close())

		if scenario == "timeout" {
			fx.J.mu.Lock()
			fx.J.diffLimits = diffLimits{perRun: 800 * time.Millisecond}
			fx.J.mu.Unlock()
		}
		if scenario == "startFailure" {
			diffToolPath = filepath.Join(recDir, "no-such-tool")
			defer func() { diffToolPath = exe }()
		}

		start := time.Now()
		entries, derr := fx.J.Diff(DiffOptions{})
		if time.Since(start) > 20*time.Second {
			rt.Fatalf("Diff took %v", time.Since(start))
		}
		requireNoTemps(rt, fx.Session)

		if len(entries) != 1 {
			rt.Fatalf("scenario %s: Diff returned %v, want one item", scenario, entries)
		}
		it := entries[0].(Item)
		if it.Path != rel || it.Orig != rel {
			rt.Fatalf("scenario %s: item %+v is not for %q", scenario, it, rel)
		}

		// The tool's own record, when it ran.
		raw, rerr := os.ReadFile(rec)
		ran := rerr == nil
		if ran {
			defer os.Remove(rec)
			var got standInRecord
			must("decode the record", json.Unmarshal(raw, &got))
			if len(got.Args) != 7 || !slices.Equal(got.Args[:5], []string{"-u", "-L", "old", "-L", "new"}) {
				rt.Fatalf("scenario %s: arguments %q", scenario, got.Args)
			}
			absSession, _ := filepath.Abs(fx.Session)
			for _, a := range got.Args[5:] {
				if filepath.Dir(a) != absSession || !strings.HasPrefix(filepath.Base(a), diffTempPrefix) {
					rt.Fatalf("scenario %s: argument %q is not a Diff_Temp_File of the Session_Dir", scenario, a)
				}
			}
			for _, a := range got.Args[5:] { // the first five are the fixed arguments, which a project name may equal
				if a == rel || a == dirName || a == fileName || strings.Contains(a, fx.Project) {
					rt.Fatalf("scenario %s: argument %q holds project data", scenario, a)
				}
			}
			if !slices.Equal(got.Env, []string{"LC_ALL=C"}) {
				rt.Fatalf("scenario %s: environment %q", scenario, got.Env)
			}
		}

		switch scenario {
		case "success":
			if !ran || it.Kind != KindModified || derr != nil || !strings.Contains(it.Text, "@@ recorded @@") {
				rt.Fatalf("success: ran %v, item %+v, error %v", ran, it, derr)
			}
		case "sizeCap":
			if ran || it.Kind != KindNotCompared || derr != nil {
				rt.Fatalf("size cap: ran %v, item %+v, error %v", ran, it, derr)
			}
		case "timeout":
			if !ran || it.Kind != KindNotCompared || derr != nil {
				rt.Fatalf("timeout: ran %v, item %+v, error %v", ran, it, derr)
			}
		case "startFailure":
			if ran || it.Kind != KindNotCompared || derr == nil {
				rt.Fatalf("start failure: ran %v, item %+v, error %v", ran, it, derr)
			}
		case "exit2":
			if !ran || it.Kind != KindNotCompared || derr == nil || strings.Contains(derr.Error(), standInStderr) {
				rt.Fatalf("exit 2: ran %v, item %+v, error %v", ran, it, derr)
			}
		}
	})
	for _, s := range scenarios {
		if seen[s] == 0 {
			t.Errorf("scenario %q was never drawn", s)
		}
	}
}
