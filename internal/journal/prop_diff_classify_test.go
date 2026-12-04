//go:build darwin

package journal

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 34 checks the kind that Diff gives to one path for a generated pair of states. The baseline (absent, a file, a
// directory or a symlink) is built on the host before the Journal sees anything. The current state (those four, or a
// FIFO or a socket) is reached through the hooks, with the host making the FIFO or socket where no hook may. The pair
// decides the kind by the rules of Requirement 19, which the oracle below states in its own words:
//
//	equal                                            no item
//	absent then present                              added
//	present then absent                              removed
//	different types                                  type-changed, the text names both
//	two files with different bytes, or two symlinks
//	with different targets                           modified (a file: a unified diff; a symlink: both targets)
//	same type and content, different bits            mode-changed, the text states both in octal
//
// The symlinks point at a file that cannot be opened and at a FIFO, so a Diff that followed one would fail or block. A
// FIFO and a socket must come back as a type name within the guard time.
//
// The property fails when any kind, any current type, or a current symlink to each trap was never generated.

type clsState struct {
	Kind   string // "absent", "file", "dir", "symlink", "fifo" or "socket"
	Data   string
	Mode   os.FileMode
	Target string
}

func (s clsState) String() string {
	return fmt.Sprintf("%s %04o %q -> %q", s.Kind, s.Mode, s.Data, s.Target)
}

// clsKind is the oracle: the kind that the Requirement 19 rules give for the pair, or "" for no item.
func clsKind(a, b clsState) Kind {
	switch {
	case a.Kind == "absent" && b.Kind == "absent":
		return ""
	case a.Kind == "absent":
		return KindAdded
	case b.Kind == "absent":
		return KindRemoved
	case a.Kind != b.Kind:
		return KindTypeChanged
	case a.Kind == "symlink":
		if a.Target != b.Target {
			return KindModified
		}
		return ""
	case a.Kind == "file" && a.Data != b.Data:
		return KindModified
	case a.Mode != b.Mode:
		return KindModeChanged
	}
	return ""
}

func clsName(k string) string {
	if k == "dir" {
		return "directory"
	}
	return k
}

func TestProp34DiffClassifiesEachDifferenceByItsStatePair(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()

	pool := []string{"one\n", "two\n", "three\n", "x"}
	fileData := rapid.Custom(func(rt *rapid.T) string {
		return strings.Join(rapid.SliceOfN(rapid.SampledFrom(pool), 1, 3).Draw(rt, "lines"), "")
	})
	fileMode := rapid.SampledFrom([]os.FileMode{0o644, 0o600, 0o640})
	dirMode := rapid.SampledFrom([]os.FileMode{0o755, 0o700, 0o750})
	target := rapid.SampledFrom([]string{"sec", "pp", "gone", "../x"})
	state := func(kinds ...string) *rapid.Generator[clsState] {
		return rapid.Custom(func(rt *rapid.T) clsState {
			switch k := rapid.SampledFrom(kinds).Draw(rt, "kind"); k {
			case "file":
				return clsState{Kind: k, Data: fileData.Draw(rt, "data"), Mode: fileMode.Draw(rt, "mode")}
			case "dir":
				return clsState{Kind: k, Mode: dirMode.Draw(rt, "mode")}
			case "symlink":
				return clsState{Kind: k, Target: target.Draw(rt, "target")}
			default:
				return clsState{Kind: k, Mode: 0o600}
			}
		})
	}

	seenKind := map[Kind]int{}
	seenNow := map[string]int{}
	seenTrap := map[string]int{}
	rapid.Check(t, func(rt *rapid.T) {
		fx := newOpsFixture(rt, outer)
		must := func(what string, err error) {
			rt.Helper()
			if err != nil {
				rt.Fatalf("%s: %v", what, err)
			}
		}
		// Entries that no step touches: the traps for a Diff that follows a symlink or opens a FIFO.
		addFile(rt, fx.Project, "sec", []byte("SECRET-TARGET-BYTES"), 0o000)
		addFifo(rt, fx.Project, "pp", 0o600)

		before := state("absent", "file", "dir", "symlink").Draw(rt, "baseline")
		now := state("absent", "file", "dir", "symlink", "fifo", "socket").Draw(rt, "current")
		const p = "t"
		abs := filepath.Join(fx.Project, p)
		switch before.Kind {
		case "file":
			addFile(rt, fx.Project, p, []byte(before.Data), before.Mode)
		case "dir":
			addDir(rt, fx.Project, p, before.Mode)
		case "symlink":
			addSymlink(rt, fx.Project, p, before.Target)
		}

		// Reach the current state through the hooks.
		sameFile := before.Kind == "file" && now.Kind == "file"
		sameDir := before.Kind == "dir" && now.Kind == "dir"
		switch {
		case sameFile:
			must("BeforeModify", fx.J.BeforeModify(p))
			must("chmod", fx.Root.Chmod(p, 0o600))
			f, err := fx.Root.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0)
			must("open", err)
			_, err = f.WriteString(now.Data)
			must("write", err)
			must("close", f.Close())
			must("chmod", fx.Root.Chmod(p, now.Mode))
		case sameDir:
			must("BeforeModify", fx.J.BeforeModify(p))
			must("chmod", fx.Root.Chmod(p, now.Mode))
		default:
			if before.Kind != "absent" {
				must("BeforeRemove", fx.J.BeforeRemove(p))
				must("remove", fx.Root.Remove(p))
			}
			switch now.Kind {
			case "file", "fifo", "socket":
				if now.Kind != "file" && before.Kind == "absent" {
					// A record is needed for a path that was absent: the session made a file, and the host replaced it.
					f, err := fx.Root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
					must("create", err)
					must("Created", fx.J.Created(p))
					must("close", f.Close())
					must("host remove", os.Remove(abs))
				}
				switch now.Kind {
				case "file":
					f, err := fx.Root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
					must("create", err)
					must("Created", fx.J.Created(p))
					_, err = f.WriteString(now.Data)
					must("write", err)
					must("close", f.Close())
					must("chmod", fx.Root.Chmod(p, now.Mode))
				case "fifo":
					mkfifo(rt, abs, 0o640)
				case "socket":
					addSocket(rt, fx.Project, p, 0o640)
				}
			case "dir":
				must("mkdir", fx.Root.Mkdir(p, 0o700))
				must("Created", fx.J.Created(p))
				must("chmod", fx.Root.Chmod(p, now.Mode))
			case "symlink":
				must("symlink", fx.Root.Symlink(now.Target, p))
				must("Created", fx.J.Created(p))
			case "absent":
				if before.Kind == "absent" && rapid.Bool().Draw(rt, "createAndRemove") {
					f, err := fx.Root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
					must("create", err)
					must("Created", fx.J.Created(p))
					must("close", f.Close())
					must("BeforeRemove", fx.J.BeforeRemove(p))
					must("remove", fx.Root.Remove(p))
				}
			}
		}

		var entries []Entry
		var derr error
		if err := callWithin(rt, guardTimeout, func() error {
			entries, derr = fx.J.Diff(DiffOptions{})
			return nil
		}); err != nil {
			rt.Fatalf("Diff did not return in time for %v then %v: %v", before, now, err)
		}
		if derr != nil {
			rt.Fatalf("Diff = %v for %v then %v", derr, before, now)
		}
		want := clsKind(before, now)
		seenNow[now.Kind]++
		if now.Kind == "symlink" && (now.Target == "sec" || now.Target == "pp") {
			seenTrap[now.Target]++
		}
		if want == "" {
			if len(entries) != 0 {
				rt.Fatalf("Diff = %v for %v then %v, want no item", entries, before, now)
			}
			seenKind[""]++
			return
		}
		if len(entries) != 1 {
			rt.Fatalf("Diff = %v for %v then %v, want one %s item", entries, before, now, want)
		}
		it := entries[0].(Item)
		if it.Kind != want || it.Path != p || it.Orig != p {
			rt.Fatalf("item = %+v for %v then %v, want kind %s at %q", it, before, now, want, p)
		}
		seenKind[want]++
		if strings.Contains(it.Text, "SECRET-TARGET-BYTES") {
			rt.Fatalf("the text holds the bytes of a symlink target: %q", it.Text)
		}

		// The text of each kind.
		has := func(subs ...string) {
			rt.Helper()
			for _, s := range subs {
				if !strings.Contains(it.Text, s) {
					rt.Fatalf("text %q for %v then %v lacks %q", it.Text, before, now, s)
				}
			}
		}
		switch want {
		case KindModified:
			if now.Kind == "file" {
				has("--- old\n+++ new\n", "@@")
				if before.Mode != now.Mode {
					first, _, _ := strings.Cut(it.Text, "\n")
					if !strings.Contains(first, fmt.Sprintf("%04o", before.Mode)) || !strings.Contains(first, fmt.Sprintf("%04o", now.Mode)) {
						rt.Fatalf("first line %q lacks both modes", first)
					}
				}
			} else {
				has(before.Target, now.Target)
			}
		case KindAdded:
			switch now.Kind {
			case "file":
				has("--- old\n+++ new\n", "@@", "+")
			case "dir":
				has("directory")
			case "symlink":
				has(now.Target)
			default:
				has(now.Kind)
			}
		case KindRemoved:
			has(clsName(before.Kind))
		case KindTypeChanged:
			has(clsName(before.Kind), clsName(now.Kind))
		case KindModeChanged:
			has(fmt.Sprintf("%04o", before.Mode), fmt.Sprintf("%04o", now.Mode))
		}
	})
	for _, k := range []Kind{"", KindAdded, KindRemoved, KindModified, KindTypeChanged, KindModeChanged} {
		if seenKind[k] == 0 {
			t.Errorf("no generated pair gave kind %q", k)
		}
	}
	for _, k := range []string{"absent", "file", "dir", "symlink", "fifo", "socket"} {
		if seenNow[k] == 0 {
			t.Errorf("no generated pair ended with a %s", k)
		}
	}
	for _, k := range []string{"sec", "pp"} {
		if seenTrap[k] == 0 {
			t.Errorf("no generated pair ended with a symlink to %q", k)
		}
	}
}
