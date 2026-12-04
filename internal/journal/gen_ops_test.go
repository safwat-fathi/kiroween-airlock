//go:build darwin

package journal

// The operation-sequence generator (task 9.2). Properties 24 and 28 to 36 build on it, so every name marked "API"
// below is stable.
//
// What it does. runOps draws a small starting tree, writes it into the fixture's project directory, takes the
// pre-run snapshot, and then draws and applies 0 to MaxSteps steps. A step is applied exactly as p9fs will call the
// Journal: the matching hook first (BeforeModify, BeforeRemove or BeforeRename), then the capfs.Root operation, then
// Created or Renamed. The generator keeps an in-memory model of the live tree (a treeSnapshot, so it compares with
// snapshotTree directly) and draws only steps that are valid in that model. A hook or an operation that fails is a
// test failure (Fatalf), never a skipped step.
//
// API index
//
//	fixture      newOpsFixture, newOpsFixtureWith
//	run          runOps, genOpsRunData, newOpsRun, (*opsRun).Start / Apply / Finish
//	types        opsRun, opsStep, opsKind (opsCreateFile ... opsShape158), opsWriteMode, opsOpts, opsCounters
//	checks       (*opsRun).CheckModel, CheckRecords, ReplayUndo, Describe
//
// Calling it from a stateful property
//
//	func TestPropNN(t *testing.T) {
//		isolateEnv(t)
//		noSync(t) // once, on the outer t: the Pre_Image fsync becomes a counting no-op
//		outer := t.TempDir()
//		var total opsCounters
//		rapid.Check(t, func(rt *rapid.T) {
//			fx := newOpsFixture(rt, outer) // a Journal whose undo Sync is a no-op; closed when the check ends
//			run := runOps(rt, fx, opsOpts{})
//			total.Add(run.Counters)
//			... run.Fx.J.Rollback(); compare snapshotTree(rt, run.Fx.Project) with run.Pre ...
//		})
//		if total.ModifyRenameOverModify == 0 { t.Fatal("the shape of Requirement 15.8 was never generated") }
//	}
//
// Why there is no live-generator form. rapid.Custom runs its cleanups when the generator function returns, so a
// Generator that built the fixture would hand the property a closed Journal. runOps is therefore a function that the
// property body calls. genOpsRunData wraps it as a Generator for the cases that need only the recorded data (Steps,
// Pre, Model, Records, Counters), such as Generator.Example for a fixed seed.
//
// The names of the starting tree come from a small lower-case alphabet (APFS is case-insensitive, Decision D-13), so
// collisions, rename-over and remove-then-recreate happen often.

import (
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// ---------------------------------------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------------------------------------

// opsKind names a step. The nine primitive kinds are what a step in opsRun.Steps can have. opsShape158 is the name of
// the dedicated weighted draw that expands into three primitive steps (see opsGroupShape158).
type opsKind string

const (
	opsCreateFile opsKind = "create-file"
	opsMkdir      opsKind = "mkdir"
	opsSymlink    opsKind = "symlink"
	opsWrite      opsKind = "write"
	opsTruncate   opsKind = "truncate"
	opsChmod      opsKind = "chmod"
	opsRemove     opsKind = "remove"
	opsRename     opsKind = "rename"      // to a name that does not exist
	opsRenameOver opsKind = "rename-over" // over an existing entry
	opsShape158   opsKind = "shape15_8"   // a draw, not a step: modify P, rename R over P, modify P again
)

// opsGroupShape158 is the Group of the three steps that one opsShape158 draw expands into.
const opsGroupShape158 = "shape15_8"

// opsPrimitiveKinds lists the kinds that appear in opsRun.Steps, in a fixed order. opsAllKinds adds opsShape158.
var (
	opsPrimitiveKinds = []opsKind{opsCreateFile, opsMkdir, opsSymlink, opsWrite, opsTruncate, opsChmod, opsRemove, opsRename, opsRenameOver}
	opsAllKinds       = append(slices.Clone(opsPrimitiveKinds), opsShape158)
)

// opsWriteMode says how a write step changes the bytes: overwrite at an offset, append (O_APPEND), or replace
// (O_TRUNC, then write from offset 0).
type opsWriteMode string

const (
	opsWriteAt      opsWriteMode = "at"
	opsWriteAppend  opsWriteMode = "append"
	opsWriteReplace opsWriteMode = "replace"
)

// opsOpts configures runOps. The zero value is the default: 0 to 40 steps, every kind, permission changes on.
type opsOpts struct {
	// MaxSteps is the most steps a run applies. 0 means 40. A negative value means no steps: the run is only the
	// starting tree.
	MaxSteps int
	// MinSteps is the fewest steps a run applies (0 by default). It is best effort: the run stops early when the
	// model offers no valid step of an allowed kind, which happens only when OnlyKinds restricts the draw.
	MinSteps int
	// BiasRenameOver raises the weight of rename-over and of the Requirement 15.8 shape.
	BiasRenameOver bool
	// NoPermChanges leaves out chmod steps, and starting and created files lack no owner-write bit, so every file is
	// writable. Without it a run has chmod steps and files whose mode lacks owner-write (0444, 0400).
	NoPermChanges bool
	// OnlyKinds, when not empty, restricts the draw to these kinds (opsShape158 may be listed). The three steps of a
	// shape draw still use write, truncate and chmod, whatever OnlyKinds says.
	OnlyKinds []opsKind
	// AfterStep, when not nil, is called after every primitive step has been applied and logged, with the model
	// already updated and the step's Records not yet filled (they are filled by Finish).
	AfterStep func(tb rapid.TB, r *opsRun, st *opsStep)
}

// withDefaults returns o with MaxSteps and MinSteps in range.
func (o opsOpts) withDefaults() opsOpts {
	switch {
	case o.MaxSteps == 0:
		o.MaxSteps = 40
	case o.MaxSteps < 0:
		o.MaxSteps = 0
	}
	o.MinSteps = min(max(o.MinSteps, 0), o.MaxSteps)
	return o
}

// opsStep is one applied step, as the log records it. The arguments that a kind does not use are zero.
type opsStep struct {
	Index int     // 0-based position in opsRun.Steps
	Kind  opsKind // a primitive kind
	Group string  // "" or opsGroupShape158 for the three steps of a shape draw

	Path   string      // the entry acted on; for rename and rename-over, the source
	To     string      // rename and rename-over: the destination
	Mode   os.FileMode // create-file, mkdir and chmod: the permission bits asked for (a create applies the umask)
	Data   string      // create-file: the initial bytes; write: the bytes written
	Write  opsWriteMode
	Off    int64  // write at: the offset (never past the end of the file)
	Size   int64  // truncate: the new size
	Target string // symlink: the stored target, exactly as given to Root.Symlink

	Old         treeEntry  // the entry at Path before the step; Kind "" when there was none
	Over        treeEntry  // rename-over: the entry at To that the rename replaced; Kind "" otherwise
	StateBefore entryState // the Entry_State of the hooked path (Path, or To for a rename) before the hook ran

	Calls    []string     // the hooks and capfs.Root operations the step made, in order, with their arguments
	FirstRec int          // the 0-based index in opsRun.Records of the first record the step appended
	NRecs    int          // how many records the step appended (a hook that saves nothing appends none)
	Records  []undoRecord // the step's records, a sub-slice of opsRun.Records; filled by Finish

	Err error // non-nil only on the step that failed; the generator calls Fatalf right after it
}

// String describes the step on one line.
func (s opsStep) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%2d. %s %s", s.Index+1, s.Kind, s.Path)
	switch s.Kind {
	case opsCreateFile:
		fmt.Fprintf(&b, " mode %04o, %s", s.Mode, goDataDesc(s.Data))
	case opsMkdir:
		fmt.Fprintf(&b, " mode %04o", s.Mode)
	case opsSymlink:
		fmt.Fprintf(&b, " -> %q", s.Target)
	case opsWrite:
		fmt.Fprintf(&b, " %s", s.Write)
		if s.Write == opsWriteAt {
			fmt.Fprintf(&b, " offset %d", s.Off)
		}
		fmt.Fprintf(&b, ", %s", goDataDesc(s.Data))
	case opsTruncate:
		fmt.Fprintf(&b, " to %d", s.Size)
	case opsChmod:
		fmt.Fprintf(&b, " to %04o", s.Mode)
	case opsRename:
		fmt.Fprintf(&b, " -> %s", s.To)
	case opsRenameOver:
		fmt.Fprintf(&b, " -> %s, replacing %s", s.To, s.Over)
	}
	if s.Group != "" {
		fmt.Fprintf(&b, " [%s]", s.Group)
	}
	fmt.Fprintf(&b, "  (records %d..%d)", s.FirstRec, s.FirstRec+s.NRecs)
	if s.Err != nil {
		fmt.Fprintf(&b, "  FAILED: %v", s.Err)
	}
	return b.String()
}

// opsCounters counts the cases a run reached. Every field is an int, so Add sums them with reflection and a field
// added later is summed too. A property that depends on a case adds the counters of every check and fails when the
// total is zero. The self-test fails when any field of the total is zero after 100 checks.
type opsCounters struct {
	Steps int // primitive steps applied

	CreateFiles int // create-file steps
	Mkdirs      int // mkdir steps
	Symlinks    int // symlink-creation steps
	Writes      int // write steps (at, append and replace)
	Truncates   int // truncate steps
	Chmods      int // chmod steps, of a file, a directory or a symlink
	Removes     int // remove steps (of a file, a symlink or an empty directory)
	Renames     int // rename steps to a name that did not exist
	RenameOver  int // rename steps over an existing entry

	RemovedDirs     int // Removes of an empty directory
	RemovedSymlinks int // Removes of a symlink
	RenameOverDirs  int // RenameOver of a directory over an empty directory
	Shape158        int // dedicated shape draws made (each expands into three steps)

	// ModifyRenameOverModify counts the shape of Requirement 15.8: a regular file P is modified (write, truncate or
	// chmod), a different regular file R is renamed over P (possibly with other steps on other entries between), and P
	// is modified again, with nothing else done to P itself in between. A shape draw makes one on purpose, and the
	// ordinary draw makes them by chance. The count is per occurrence of the second modify.
	ModifyRenameOverModify int

	// DirRenamedWithChildren counts rename and rename-over steps whose source is a directory that held at least one
	// entry (a rename that moves a subtree).
	DirRenamedWithChildren int

	// NeededOverride counts the undo records whose restore must use the permission override of Requirement 17
	// criterion 8: a modify or remove record of a regular file that is undone while a regular file without owner-write
	// stands at its path. It is computed at Finish by replaying the undo log on the final model, newest record first,
	// with the same per-record rules as Rollback, so it is exact for this run and not an approximation from the final
	// tree alone.
	NeededOverride int

	ZeroByteFiles          int // regular files of 0 bytes, in the starting tree or produced by a step
	FilesWithoutOwnerWrite int // regular files whose mode lacks owner-write, in the starting tree or produced by a step
	SymlinkWithDotDot      int // symlinks whose target has a ".." component, in the starting tree or created
}

// Add adds every counter of o to c.
func (c *opsCounters) Add(o opsCounters) {
	dst, src := reflect.ValueOf(c).Elem(), reflect.ValueOf(o)
	for i := 0; i < dst.NumField(); i++ {
		dst.Field(i).SetInt(dst.Field(i).Int() + src.Field(i).Int())
	}
}

// opsCounter is one field of opsCounters.
type opsCounter struct {
	Name  string
	Value int
}

// Fields returns the name and value of every counter, in declaration order.
func (c opsCounters) Fields() []opsCounter {
	v, t := reflect.ValueOf(c), reflect.TypeOf(c)
	out := make([]opsCounter, v.NumField())
	for i := range out {
		out[i] = opsCounter{Name: t.Field(i).Name, Value: int(v.Field(i).Int())}
	}
	return out
}

// Of returns the number of steps of the given primitive kind. It is 0 for opsShape158, which is counted by Shape158.
func (c opsCounters) Of(k opsKind) int {
	switch k {
	case opsCreateFile:
		return c.CreateFiles
	case opsMkdir:
		return c.Mkdirs
	case opsSymlink:
		return c.Symlinks
	case opsWrite:
		return c.Writes
	case opsTruncate:
		return c.Truncates
	case opsChmod:
		return c.Chmods
	case opsRemove:
		return c.Removes
	case opsRename:
		return c.Renames
	case opsRenameOver:
		return c.RenameOver
	case opsShape158:
		return c.Shape158
	default:
		return 0
	}
}

// opsRun is one generated run: the fixture, the starting tree, every step, the model of the live tree, and the
// counters. Its fields are read-only for a caller.
type opsRun struct {
	Fx   *journalFixture // the fixture the run used; after the check ends its Journal and Root are closed
	Opts opsOpts         // the options, with the defaults filled in

	Pre   treeSnapshot // snapshotTree of the project before the first step
	Model treeSnapshot // the model of the live tree after the last step; equals snapshotTree (CheckModel)

	Steps   []opsStep    // the steps in the order they were applied
	Records []undoRecord // every record of undo.jsonl at Finish, in order

	Counters opsCounters

	pristine map[string]bool // paths whose entry is the starting entry, untouched so far
	shape    map[string]int  // regular file -> 1 modified, 2 modified and then replaced by a rename-over
	dataSeq  uint64          // makes the bytes of every draw differ even when rapid draws equal seeds
}

// ---------------------------------------------------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------------------------------------------------

// newOpsFixture builds the fixture a run needs: a Journal over a real Capfs_Root on a fresh directory below outer, an
// unlimited budget, and an undo descriptor whose Sync only counts (journalOpts{noUndoSync: true}). The caller must have
// called noSync(t) once on the outer *testing.T, so the Pre_Image fsync is a no-op too. Both together keep a stateful
// property from spending its checks in F_FULLFSYNC. runOps refuses a fixture built any other way.
//
// tb is the *rapid.T of the check, so the Journal is closed when the check ends.
func newOpsFixture(tb testTB, outer string) *journalFixture {
	tb.Helper()
	return newOpsFixtureWith(tb, outer, journalOpts{})
}

// newOpsFixtureWith is newOpsFixture with the permit of opts. It forces noUndoSync. Do not set a budget that a step can
// exhaust: a hook that returns quota.ErrFull is a failed step, and a failed step is a test failure.
func newOpsFixtureWith(tb testTB, outer string, opts journalOpts) *journalFixture {
	tb.Helper()
	opts.noUndoSync = true
	base := freshDir(tb, outer)
	// Registered first, so it runs last: after the fixture's own cleanups have closed the Journal and the Root and made
	// every directory writable again. A property that runs 1,000 checks then does not keep 1,000 trees on the disk.
	tb.Cleanup(func() { os.RemoveAll(base) })
	return newJournalIn(tb, base, opts)
}

// opsRequireFast fails the test unless fx was built by newOpsFixture and noSync is installed.
func opsRequireFast(tb rapid.TB, fx *journalFixture) {
	tb.Helper()
	if fx == nil || fx.J == nil || fx.Undo == nil || fx.Undo.realSync {
		tb.Fatalf("ops: build the fixture with newOpsFixture (journalOpts{noUndoSync: true}), so the undo Sync is a no-op")
	}
	if reflect.ValueOf(syncFile).Pointer() == reflect.ValueOf((*os.File).Sync).Pointer() {
		tb.Fatalf("ops: call noSync(t) once on the outer test, so the Pre_Image fsync is a no-op")
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------------------------------------------------

// runOps draws a starting tree, builds it in fx.Project, and draws and applies up to opts.MaxSteps steps. fx must be a
// fresh newOpsFixture with an empty project directory and an empty undo log, and noSync must be installed. It
// finishes the run (see Finish) before it returns.
func runOps(t *rapid.T, fx *journalFixture, opts opsOpts) *opsRun {
	t.Helper()
	r := newOpsRun(fx, opts)
	r.Start(t, r.drawStart(t))

	n := rapid.OneOf(
		rapid.IntRange(r.Opts.MinSteps, r.Opts.MaxSteps),
		rapid.IntRange(max(r.Opts.MinSteps, r.Opts.MaxSteps/2), r.Opts.MaxSteps),
	).Draw(t, "steps")
	for len(r.Steps) < n {
		v := goViewOf(r.Model)
		bag := r.kindBag(v, n-len(r.Steps))
		if len(bag) == 0 {
			break
		}
		kind := rapid.SampledFrom(bag).Draw(t, "kind")
		if kind == opsShape158 {
			r.runShape(t, v)
			continue
		}
		r.Apply(t, r.drawStep(t, kind, v))
	}
	r.Finish(t)
	return r
}

// genOpsRunData is runOps as a Generator, for tests that need only the data of a run. The Journal and Root of the
// returned run are already closed (rapid cleans up when a Custom generator returns), so Rollback and Diff cannot be
// called on it. Steps, Pre, Model, Records, Counters and Describe stay valid.
func genOpsRunData(outer string, opts opsOpts) *rapid.Generator[*opsRun] {
	return rapid.Custom(func(t *rapid.T) *opsRun {
		return runOps(t, newOpsFixture(t, outer), opts)
	})
}

// newOpsRun starts an empty run on fx. Call Start, Apply for each step and Finish, as runOps does. A directed test
// uses this to run chosen steps through the same code that the generator uses.
func newOpsRun(fx *journalFixture, opts opsOpts) *opsRun {
	return &opsRun{Fx: fx, Opts: opts.withDefaults(), pristine: map[string]bool{}, shape: map[string]int{}}
}

// Start builds tree in the project directory (parents before children, each entry with exactly its mode whatever the
// umask), snapshots it as Pre, and makes it the model. tree's root entry "." is optional and is always a directory of
// mode 0755. Start fails the test when the project is not empty, the undo log is not empty, noSync is not installed,
// or the tree on disk differs from tree.
func (r *opsRun) Start(tb rapid.TB, tree treeSnapshot) {
	tb.Helper()
	opsRequireFast(tb, r.Fx)
	if snap := snapshotTree(tb, r.Fx.Project); len(snap) != 1 {
		tb.Fatalf("ops: the project directory must be empty; it holds %v", snap.names())
	}
	if n := r.Fx.Undo.Writes(); n != 0 {
		tb.Fatalf("ops: the undo log must be empty; the Journal has made %d writes", n)
	}
	want := goClone(tree)
	want["."] = treeEntry{Kind: kindDir, Perm: 0o755}
	for _, p := range want.names() {
		e := want[p]
		switch {
		case p == ".":
		case e.Kind == kindDir:
			addDir(tb, r.Fx.Project, p, e.Perm)
		case e.Kind == kindFile:
			addFile(tb, r.Fx.Project, p, []byte(e.Data), e.Perm)
		case e.Kind == kindSymlink:
			addSymlink(tb, r.Fx.Project, p, e.Target)
		default:
			tb.Fatalf("ops: the starting entry %q has kind %q", p, e.Kind)
		}
	}
	r.Pre = snapshotTree(tb, r.Fx.Project)
	if msg := equalSnapshots(want, r.Pre); msg != "" {
		tb.Fatalf("ops: the starting tree on disk differs from its description (generator bug):\n%s", msg)
	}
	r.Model = goClone(r.Pre)
	for _, p := range r.Pre.names() {
		if p != "." {
			r.pristine[p] = true
			r.countEntry(p, r.Pre[p])
		}
	}
}

// Apply runs one step exactly as p9fs will: the hook first (none for a create), then the capfs.Root operation, then
// Created or Renamed. It fills the step's Old, Over, StateBefore, Calls, FirstRec and NRecs, updates the model and the
// counters, appends the step to Steps, and calls Opts.AfterStep. A hook or an operation that fails records the step with
// Err set, leaves the model unchanged, and fails the test.
//
// The step must be valid in the current model. Apply does not check that: the real operation does, and its error is the
// failure.
func (r *opsRun) Apply(tb rapid.TB, st opsStep) {
	tb.Helper()
	fx := r.Fx
	st.Index = len(r.Steps)
	st.Old, st.Over = r.Model[st.Path], treeEntry{}
	hooked := st.Path
	if st.To != "" {
		st.Over = r.Model[st.To]
		hooked = st.To
	}
	st.StateBefore = stateOf(fx.J, hooked)
	first := fx.Undo.Writes()

	// call runs a hook or an operation that the step logs; must checks an error that the step does not log.
	call := func(name string, err error) {
		tb.Helper()
		st.Calls = append(st.Calls, name)
		if err != nil {
			r.failStep(tb, &st, name, err)
		}
	}
	must := func(what string, err error) {
		tb.Helper()
		if err != nil {
			r.failStep(tb, &st, what, err)
		}
	}

	next := st.Old // the entry at Path after the step; a create replaces it, a remove and a rename ignore it
	switch st.Kind {
	case opsCreateFile:
		f, err := fx.Root.OpenFile(st.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, st.Mode)
		call(fmt.Sprintf("Root.OpenFile(%s, O_WRONLY|O_CREATE|O_EXCL, %04o)", st.Path, st.Mode), err)
		defer f.Close() //nolint:errcheck // a backstop for the failure paths; the success path checks Close below
		fi, err := f.Stat()
		must("stat the created file", err)
		call(fmt.Sprintf("Created(%s)", st.Path), fx.J.Created(st.Path))
		if st.Data != "" {
			call(fmt.Sprintf("BeforeModify(%s)", st.Path), fx.J.BeforeModify(st.Path)) // a created entry: a no-op
			_, err = f.WriteString(st.Data)
			must("write the initial bytes", err)
		}
		must("close the created file", f.Close())
		next = treeEntry{Kind: kindFile, Perm: fi.Mode().Perm(), Data: st.Data}

	case opsMkdir:
		call(fmt.Sprintf("Root.Mkdir(%s, %04o)", st.Path, st.Mode), fx.Root.Mkdir(st.Path, st.Mode))
		fi, err := fx.Root.Stat(st.Path)
		must("stat the created directory", err)
		call(fmt.Sprintf("Created(%s)", st.Path), fx.J.Created(st.Path))
		next = treeEntry{Kind: kindDir, Perm: fi.Mode().Perm()}

	case opsSymlink:
		call(fmt.Sprintf("Root.Symlink(%q, %s)", st.Target, st.Path), fx.Root.Symlink(st.Target, st.Path))
		call(fmt.Sprintf("Created(%s)", st.Path), fx.J.Created(st.Path))
		next = treeEntry{Kind: kindSymlink, Target: st.Target}

	case opsWrite:
		call(fmt.Sprintf("BeforeModify(%s)", st.Path), fx.J.BeforeModify(st.Path))
		flags := os.O_WRONLY
		switch st.Write {
		case opsWriteAt:
		case opsWriteAppend:
			flags |= os.O_APPEND
		case opsWriteReplace:
			flags |= os.O_TRUNC
		default:
			tb.Fatalf("ops: unknown write mode %q", st.Write)
		}
		f, err := fx.Root.OpenFile(st.Path, flags, 0)
		call(fmt.Sprintf("Root.OpenFile(%s, %s)", st.Path, st.Write), err)
		defer f.Close() //nolint:errcheck // a backstop for the failure paths; the success path checks Close below
		if st.Write == opsWriteAt {
			_, err = f.WriteAt([]byte(st.Data), st.Off)
		} else {
			_, err = f.WriteString(st.Data)
		}
		must("write", err)
		must("close the written file", f.Close())
		old := st.Old.Data
		switch st.Write {
		case opsWriteAt:
			off := int(st.Off)
			next.Data = old[:off] + st.Data + old[min(off+len(st.Data), len(old)):]
		case opsWriteAppend:
			next.Data = old + st.Data
		case opsWriteReplace:
			next.Data = st.Data
		}

	case opsTruncate:
		call(fmt.Sprintf("BeforeModify(%s)", st.Path), fx.J.BeforeModify(st.Path))
		call(fmt.Sprintf("Root.Truncate(%s, %d)", st.Path, st.Size), fx.Root.Truncate(st.Path, st.Size))
		if old := st.Old.Data; st.Size <= int64(len(old)) {
			next.Data = old[:st.Size]
		} else {
			next.Data = old + strings.Repeat("\x00", int(st.Size)-len(old))
		}

	case opsChmod:
		call(fmt.Sprintf("BeforeModify(%s)", st.Path), fx.J.BeforeModify(st.Path))
		call(fmt.Sprintf("Root.Chmod(%s, %04o)", st.Path, st.Mode), fx.Root.Chmod(st.Path, st.Mode))
		if st.Old.Kind != kindSymlink { // a symlink's own bits are not part of the model
			next.Perm = st.Mode.Perm()
		}

	case opsRemove:
		call(fmt.Sprintf("BeforeRemove(%s)", st.Path), fx.J.BeforeRemove(st.Path))
		call(fmt.Sprintf("Root.Remove(%s)", st.Path), fx.Root.Remove(st.Path))

	case opsRename, opsRenameOver:
		call(fmt.Sprintf("BeforeRename(%s, %s)", st.Path, st.To), fx.J.BeforeRename(st.Path, st.To))
		call(fmt.Sprintf("Root.Rename(%s, %s)", st.Path, st.To), fx.Root.Rename(st.Path, st.To))
		call(fmt.Sprintf("Renamed(%s, %s)", st.Path, st.To), fx.J.Renamed(st.Path, st.To))

	default:
		tb.Fatalf("ops: unknown step kind %q", st.Kind)
	}

	st.FirstRec, st.NRecs = first, fx.Undo.Writes()-first
	r.commit(&st, next)
	r.Steps = append(r.Steps, st)
	if r.Opts.AfterStep != nil {
		r.Opts.AfterStep(tb, r, &r.Steps[len(r.Steps)-1])
	}
}

// failStep records the failed step, leaves the model alone, and fails the test with the log so far.
func (r *opsRun) failStep(tb rapid.TB, st *opsStep, what string, err error) {
	tb.Helper()
	st.Err = fmt.Errorf("%s: %w", what, err)
	r.Steps = append(r.Steps, *st)
	tb.Fatalf("ops: step %d (%s) failed in %s: %v\nThe model was not changed.\n%s", st.Index+1, st.Kind, what, err, r.Describe())
}

// commit updates the model, the counters and the detectors after a step succeeded.
func (r *opsRun) commit(st *opsStep, next treeEntry) {
	c := &r.Counters
	c.Steps++
	m := r.Model
	switch st.Kind {
	case opsCreateFile:
		c.CreateFiles++
		m[st.Path] = next
		r.forget(st.Path)
		r.countEntry(st.Path, next)
	case opsMkdir:
		c.Mkdirs++
		m[st.Path] = next
		r.forget(st.Path)
	case opsSymlink:
		c.Symlinks++
		m[st.Path] = next
		r.forget(st.Path)
		r.countEntry(st.Path, next)
	case opsWrite, opsTruncate, opsChmod:
		switch st.Kind {
		case opsWrite:
			c.Writes++
		case opsTruncate:
			c.Truncates++
		default:
			c.Chmods++
		}
		m[st.Path] = next
		if st.Old.Kind == kindFile {
			if r.shape[st.Path] == 2 {
				c.ModifyRenameOverModify++
			}
			r.shape[st.Path] = 1
			switch {
			case st.Kind == opsChmod && next.Perm&0o200 == 0:
				c.FilesWithoutOwnerWrite++
			case st.Kind != opsChmod && next.Data == "":
				c.ZeroByteFiles++
			}
		}
		delete(r.pristine, st.Path)
	case opsRemove:
		c.Removes++
		switch st.Old.Kind {
		case kindDir:
			c.RemovedDirs++
		case kindSymlink:
			c.RemovedSymlinks++
		}
		delete(m, st.Path)
		r.forget(st.Path)
	case opsRename, opsRenameOver:
		if st.Kind == opsRename {
			c.Renames++
		} else {
			c.RenameOver++
			if st.Old.Kind == kindDir {
				c.RenameOverDirs++
			}
		}
		if st.Old.Kind == kindDir && goHasChildren(m, st.Path) {
			c.DirRenamedWithChildren++
		}
		prev := r.shape[st.To]
		goMove(m, st.Path, st.To)
		r.forget(st.Path)
		r.forget(st.To)
		if st.Kind == opsRenameOver && st.Old.Kind == kindFile && st.Over.Kind == kindFile && prev >= 1 {
			r.shape[st.To] = 2
		}
	}
}

// forget drops what the detectors know about path and everything below it.
func (r *opsRun) forget(path string) {
	for p := range r.pristine {
		if goUnder(p, path) {
			delete(r.pristine, p)
		}
	}
	for p := range r.shape {
		if goUnder(p, path) {
			delete(r.shape, p)
		}
	}
}

// countEntry adds the entry at path to the three entry-shape counters.
func (r *opsRun) countEntry(path string, e treeEntry) {
	switch e.Kind {
	case kindFile:
		if e.Data == "" {
			r.Counters.ZeroByteFiles++
		}
		if e.Perm&0o200 == 0 {
			r.Counters.FilesWithoutOwnerWrite++
		}
	case kindSymlink:
		if slices.Contains(strings.Split(e.Target, "/"), "..") {
			r.Counters.SymlinkWithDotDot++
		}
	}
}

// Finish reads the undo log, gives every step its Records, and checks the run against itself: the model equals the live
// tree (CheckModel), and replaying the undo log on the model, newest record first, gives exactly Pre (ReplayUndo).
// It sets Counters.NeededOverride from that replay. runOps calls it. A directed test calls it after its last Apply.
func (r *opsRun) Finish(tb rapid.TB) {
	tb.Helper()
	r.Records = readUndo(tb, r.Fx.J)
	if want := r.Fx.Undo.Writes(); len(r.Records) != want {
		tb.Fatalf("ops: undo.jsonl holds %d records and the Journal made %d writes", len(r.Records), want)
	}
	for i := range r.Steps {
		st := &r.Steps[i]
		if st.FirstRec < 0 || st.FirstRec+st.NRecs > len(r.Records) {
			tb.Fatalf("ops: step %d claims records %d..%d of %d", st.Index+1, st.FirstRec, st.FirstRec+st.NRecs, len(r.Records))
		}
		st.Records = r.Records[st.FirstRec : st.FirstRec+st.NRecs]
	}
	r.CheckModel(tb)
	after, needed := r.ReplayUndo(tb)
	if msg := equalSnapshots(r.Pre, after); msg != "" {
		tb.Fatalf("ops: replaying the undo log on the model does not give the starting tree (A is the starting tree, B the replay):\n%s\n%s", msg, r.Describe())
	}
	r.Counters.NeededOverride = needed
}

// CheckModel fails the test unless the model equals snapshotTree of the live project: kinds, names, permission bits
// (not for symlinks), bytes and symlink targets.
func (r *opsRun) CheckModel(tb rapid.TB) {
	tb.Helper()
	live := snapshotTree(tb, r.Fx.Project)
	if msg := equalSnapshots(r.Model, live); msg != "" {
		tb.Fatalf("ops: the model differs from the live tree after %d steps (A is the model, B the live tree):\n%s\n%s", len(r.Steps), msg, r.Describe())
	}
}

// ReplayUndo replays r.Records on a copy of the model, newest first, with the per-record rules of Rollback, and returns
// the resulting tree and the number of restores that needed the permission override. It fails the test when a record
// cannot be undone (a non-empty directory where a file must go, a missing Pre_Image, a missing parent). It touches no
// file but the Pre_Images, which it reads.
func (r *opsRun) ReplayUndo(tb rapid.TB) (after treeSnapshot, needed int) {
	tb.Helper()
	after, needed, err := goReplayUndo(r.Model, r.Records, func(n uint64) (string, error) {
		// airlock:allow-host-fs a Pre_Image is a file in the Session_Dir, which is outside the project
		b, err := os.ReadFile(filepath.Join(r.Fx.Session, preDirName, preName(n)))
		return string(b), err
	})
	if err != nil {
		tb.Fatalf("ops: the undo log of this run cannot be replayed on the model: %v\n%s", err, r.Describe())
	}
	return after, needed
}

// CheckRecords fails the test unless every step's records are exactly what the hooks must write for it. For each step:
// a create appends one create record of the entry's type; a write, truncate or chmod appends one modify record exactly
// when the Entry_State was none, and none otherwise; a remove appends one remove record exactly when the entry existed
// and its state was not created; a rename appends that remove record for the replaced entry (if any) followed by one
// rename record. A saved record holds the entry's type, its mode and size (file), its mode (directory) or its target
// (symlink) as the model had them before the step, and a file's Pre_Image holds the bytes the model had. It also checks
// that the steps' records add up to the whole log. Call it after Finish.
func (r *opsRun) CheckRecords(tb rapid.TB) {
	tb.Helper()
	bad := func(st *opsStep, format string, args ...any) {
		tb.Helper()
		tb.Fatalf("ops: step %d (%s): %s\n%s", st.Index+1, st.Kind, fmt.Sprintf(format, args...), r.Describe())
	}
	saved := func(st *opsStep, recs []undoRecord, kind, path string, old treeEntry, want bool) {
		tb.Helper()
		if !want {
			if len(recs) != 0 {
				bad(st, "the hook appended %d records, want none (state %d)", len(recs), st.StateBefore)
			}
			return
		}
		if len(recs) != 1 {
			bad(st, "the hook appended %d records, want one %s (state %d)", len(recs), kind, st.StateBefore)
		}
		rec := recs[0]
		if rec.Kind != kind || rec.Path != path || rec.Type != goUndoType(old.Kind) {
			bad(st, "record %+v, want a %s of %s %q", rec, kind, old.Kind, path)
		}
		switch old.Kind {
		case kindFile:
			if rec.Mode == nil || rec.Size == nil || rec.Pre == nil || os.FileMode(*rec.Mode) != old.Perm || *rec.Size != uint64(len(old.Data)) {
				bad(st, "file record %+v does not hold mode %04o and size %d", rec, old.Perm, len(old.Data))
			}
			// airlock:allow-host-fs a Pre_Image is a file in the Session_Dir, which is outside the project
			b, err := os.ReadFile(filepath.Join(r.Fx.Session, preDirName, preName(*rec.Pre)))
			if err != nil || string(b) != old.Data {
				bad(st, "Pre_Image %d holds %s (err %v), want %s", *rec.Pre, goDataDesc(string(b)), err, goDataDesc(old.Data))
			}
		case kindDir:
			if rec.Mode == nil || os.FileMode(*rec.Mode) != old.Perm {
				bad(st, "directory record %+v does not hold mode %04o", rec, old.Perm)
			}
		case kindSymlink:
			if rec.Target != old.Target {
				bad(st, "symlink record holds target %q, want %q", rec.Target, old.Target)
			}
		}
	}

	total := 0
	for i := range r.Steps {
		st := &r.Steps[i]
		recs := st.Records
		total += len(recs)
		switch st.Kind {
		case opsCreateFile, opsMkdir, opsSymlink:
			typ := map[opsKind]string{opsCreateFile: undoTypeFile, opsMkdir: undoTypeDir, opsSymlink: undoTypeSymlink}[st.Kind]
			if len(recs) != 1 || recs[0].Kind != undoKindCreate || recs[0].Path != st.Path || recs[0].Type != typ {
				bad(st, "records %+v, want one create of type %s at %q", recs, typ, st.Path)
			}
		case opsWrite, opsTruncate, opsChmod:
			saved(st, recs, undoKindModify, st.Path, st.Old, st.StateBefore == stateNone)
		case opsRemove:
			saved(st, recs, undoKindRemove, st.Path, st.Old, st.StateBefore != stateCreated)
		case opsRename, opsRenameOver:
			if len(recs) == 0 || recs[len(recs)-1].Kind != undoKindRename || recs[len(recs)-1].From != st.Path || recs[len(recs)-1].To != st.To {
				bad(st, "records %+v, want the last to be a rename of %q to %q", recs, st.Path, st.To)
			}
			saved(st, recs[:len(recs)-1], undoKindRemove, st.To, st.Over, st.Over.Kind != "" && st.StateBefore != stateCreated)
		default:
			bad(st, "unknown kind")
		}
	}
	if total != len(r.Records) {
		tb.Fatalf("ops: the steps account for %d records and the log holds %d", total, len(r.Records))
	}
}

// Describe returns the starting tree and the step log, for a failure message. It names no host path.
func (r *opsRun) Describe() string {
	var b strings.Builder
	fmt.Fprintf(&b, "operation run: %d steps\nstarting tree:\n", len(r.Steps))
	for _, p := range r.Pre.names() {
		if p != "." {
			fmt.Fprintf(&b, "  %s: %s\n", p, r.Pre[p])
		}
	}
	b.WriteString("steps:\n")
	for i := range r.Steps {
		fmt.Fprintf(&b, "  %s\n", r.Steps[i])
		for _, c := range r.Steps[i].Calls {
			fmt.Fprintf(&b, "        %s\n", c)
		}
	}
	return b.String()
}

// ---------------------------------------------------------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------------------------------------------------------

// goMaxDepth is the deepest path a generated entry has: three components.
const goMaxDepth = 3

var (
	goNames = []string{"a", "b", "c", "ab", "a2", "d", "e"}

	// goFileModes are the modes of a generated file. The first three have owner-write. All have owner-read, because a
	// hook opens the file to save it.
	goFileModes     = []os.FileMode{0o600, 0o644, 0o640, 0o444, 0o400}
	goWritableModes = goFileModes[:3]

	// goDirModes all keep owner rwx: a directory without owner-write could not take a child or lose one.
	goDirModes = []os.FileMode{0o755, 0o700, 0o750}

	goWriteModes = []opsWriteMode{opsWriteAt, opsWriteAppend, opsWriteReplace}

	// goSizeGen draws a file size from 0 to 4 KiB, biased to 0, 1 and small.
	goSizeGen = rapid.OneOf(rapid.Just(0), rapid.Just(1), rapid.IntRange(2, 32), rapid.IntRange(33, 512), rapid.IntRange(513, 4096))

	// goWeights is the weight of each kind in the draw, in a fixed order, normal and with BiasRenameOver.
	goWeights = []struct {
		kind opsKind
		w    int
		bias int
	}{
		{opsCreateFile, 10, 8},
		{opsMkdir, 5, 4},
		{opsSymlink, 4, 3},
		{opsWrite, 10, 8},
		{opsTruncate, 5, 4},
		{opsChmod, 7, 5},
		{opsRemove, 7, 5},
		{opsRename, 8, 6},
		{opsRenameOver, 8, 24},
		{opsShape158, 5, 14},
	}
)

func goDepth(p string) int {
	if p == "" || p == "." {
		return 0
	}
	return strings.Count(p, "/") + 1
}

// goParent returns the directory of p, "." for an entry of the root.
func goParent(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return "."
}

func goJoin(dir, name string) string {
	if dir == "." || dir == "" {
		return name
	}
	return dir + "/" + name
}

// goUnder reports whether p is prefix or below it.
func goUnder(p, prefix string) bool {
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

func goClone(m treeSnapshot) treeSnapshot {
	out := make(treeSnapshot, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// goHasChildren reports whether the model holds an entry directly below dir.
func goHasChildren(m treeSnapshot, dir string) bool {
	for p := range m {
		if p != "." && goParent(p) == dir {
			return true
		}
	}
	return false
}

// goMove renames src to dst in the model: the entry at dst (a file, a symlink or an empty directory) is replaced and the
// subtree at src is re-keyed below dst.
func goMove(m treeSnapshot, src, dst string) {
	delete(m, dst)
	moved := map[string]treeEntry{}
	for p, e := range m {
		if goUnder(p, src) {
			moved[dst+strings.TrimPrefix(p, src)] = e
			delete(m, p)
		}
	}
	for p, e := range moved {
		m[p] = e
	}
}

// goUndoType maps a snapshot kind to the undo record entry type.
func goUndoType(kind string) string {
	switch kind {
	case kindFile:
		return undoTypeFile
	case kindDir:
		return undoTypeDir
	case kindSymlink:
		return undoTypeSymlink
	default:
		return ""
	}
}

// goFill expands seed into n bytes with splitmix64, so the bytes are a pure function of the drawn seed.
func goFill(seed uint64, n int) string {
	if n == 0 {
		return ""
	}
	b := make([]byte, n)
	x := seed
	for i := 0; i < n; i += 8 {
		x += 0x9e3779b97f4a7c15
		z := x
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		z ^= z >> 31
		for k := 0; k < 8 && i+k < n; k++ {
			b[i+k] = byte(z >> (8 * k))
		}
	}
	return string(b)
}

// goDataDesc describes bytes in a log line: the length and a checksum.
func goDataDesc(s string) string {
	if s == "" {
		return "0 bytes"
	}
	return fmt.Sprintf("%d bytes #%08x", len(s), crc32.ChecksumIEEE([]byte(s)))
}

// goContained reports whether a symlink at linkPath with the given target stays inside the project when the target is
// resolved lexically: relative, non-empty, and never more ".." components than directories above the link.
func goContained(linkPath, target string) bool {
	if target == "" || strings.HasPrefix(target, "/") {
		return false
	}
	depth := goDepth(goParent(linkPath))
	for _, c := range strings.Split(target, "/") {
		switch c {
		case "", ".":
		case "..":
			if depth--; depth < 0 {
				return false
			}
		default:
			depth++
		}
	}
	return true
}

// drawData draws the bytes of a file: a size biased to 0, 1 and small, and a content that differs from every other draw
// of the run even when rapid draws equal seeds.
func (r *opsRun) drawData(t *rapid.T, label string) string {
	size := goSizeGen.Draw(t, label+".size")
	seed := rapid.Uint64().Draw(t, label+".seed")
	r.dataSeq++
	return goFill(seed^(r.dataSeq*0x9e3779b97f4a7c15), size)
}

func (r *opsRun) fileModes() []os.FileMode {
	if r.Opts.NoPermChanges {
		return goWritableModes
	}
	return goFileModes
}

// goDrawTarget draws a symlink target for a link at linkPath: an in-tree name, a two-component path, a dangling name, or
// (below the root only) a path with ".." components that stays inside the project.
func goDrawTarget(t *rapid.T, linkPath string) string {
	forms := []string{"name", "pair", "dangling", "dotdot"}
	dirDepth := goDepth(goParent(linkPath))
	if dirDepth == 0 {
		forms = forms[:3]
	}
	switch rapid.SampledFrom(forms).Draw(t, "target.form") {
	case "name":
		return rapid.SampledFrom(goNames).Draw(t, "target.name")
	case "pair":
		return rapid.SampledFrom(goNames).Draw(t, "target.dir") + "/" + rapid.SampledFrom(goNames).Draw(t, "target.name")
	case "dangling":
		return rapid.SampledFrom([]string{"missing", "gone/x"}).Draw(t, "target.dangling")
	default:
		ups := rapid.IntRange(1, dirDepth).Draw(t, "target.ups")
		parts := make([]string, 0, ups+2)
		for i := 0; i < ups; i++ {
			parts = append(parts, "..")
		}
		for i, n := 0, rapid.IntRange(0, 2).Draw(t, "target.tail"); i < n; i++ {
			parts = append(parts, rapid.SampledFrom(goNames).Draw(t, "target.name"))
		}
		return strings.Join(parts, "/")
	}
}

// drawEntry draws the starting entry of the given kind for path.
func (r *opsRun) drawEntry(t *rapid.T, kind, path string) treeEntry {
	switch kind {
	case kindDir:
		return treeEntry{Kind: kindDir, Perm: rapid.SampledFrom(goDirModes).Draw(t, "start.dirmode")}
	case kindSymlink:
		return treeEntry{Kind: kindSymlink, Target: goDrawTarget(t, path)}
	default:
		return treeEntry{Kind: kindFile, Perm: rapid.SampledFrom(r.fileModes()).Draw(t, "start.filemode"), Data: r.drawData(t, "start.data")}
	}
}

// drawStart draws the starting tree: 0 to 12 entries, 1 to 3 components deep, with the missing parent directories made
// on the way. An entry whose path is taken, or whose parent is not a directory, is skipped.
func (r *opsRun) drawStart(t *rapid.T) treeSnapshot {
	m := treeSnapshot{".": {Kind: kindDir, Perm: 0o755}}
	n := rapid.IntRange(0, 12).Draw(t, "start.entries")
	for i := 0; i < n; i++ {
		depth := rapid.SampledFrom([]int{1, 1, 1, 2, 2, 3}).Draw(t, "start.depth")
		comps := make([]string, depth)
		for k := range comps {
			comps[k] = rapid.SampledFrom(goNames).Draw(t, "start.name")
		}
		kind := rapid.SampledFrom([]string{kindFile, kindFile, kindFile, kindDir, kindDir, kindSymlink}).Draw(t, "start.kind")
		path := strings.Join(comps, "/")
		ok := true
		if _, taken := m[path]; taken {
			ok = false
		}
		for k := 1; k < depth && ok; k++ {
			if e, have := m[strings.Join(comps[:k], "/")]; have && e.Kind != kindDir {
				ok = false
			}
		}
		if !ok {
			continue
		}
		for k := 1; k < depth; k++ {
			anc := strings.Join(comps[:k], "/")
			if _, have := m[anc]; !have {
				m[anc] = treeEntry{Kind: kindDir, Perm: rapid.SampledFrom(goDirModes).Draw(t, "start.dirmode")}
			}
		}
		m[path] = r.drawEntry(t, kind, path)
	}
	return m
}

// goSlot is a directory that can take a new entry, with the names it does not hold yet.
type goSlot struct {
	Dir   string
	Names []string
}

// goView lists what the model offers a step: the entries each kind can act on. Every list is in ascending byte order.
type goView struct {
	m          treeSnapshot
	nonRoot    []string    // every entry except the root
	files      []string    // regular files
	writable   []string    // regular files with owner-write
	removable  []string    // files, symlinks and empty directories
	slots      []goSlot    // directories at most two deep with a free name
	renameSrcs []string    // entries with a free destination; a directory with children appears three times
	overPairs  [][2]string // (source, destination) pairs that rename(2) accepts over an existing entry
}

func goViewOf(m treeSnapshot) *goView {
	v := &goView{m: m}
	paths := m.names()
	kids := map[string]int{}
	for _, p := range paths {
		if p != "." {
			kids[goParent(p)]++
		}
	}
	var dirs []string
	for _, p := range paths {
		e := m[p]
		if e.Kind == kindDir {
			dirs = append(dirs, p)
		}
		if p == "." {
			continue
		}
		v.nonRoot = append(v.nonRoot, p)
		switch e.Kind {
		case kindFile:
			v.files = append(v.files, p)
			v.removable = append(v.removable, p)
			if e.Perm&0o200 != 0 {
				v.writable = append(v.writable, p)
			}
		case kindSymlink:
			v.removable = append(v.removable, p)
		case kindDir:
			if kids[p] == 0 {
				v.removable = append(v.removable, p)
			}
		}
	}
	for _, d := range dirs {
		if goDepth(d) > goMaxDepth-1 {
			continue
		}
		var free []string
		for _, n := range goNames {
			if _, taken := m[goJoin(d, n)]; !taken {
				free = append(free, n)
			}
		}
		if len(free) > 0 {
			v.slots = append(v.slots, goSlot{Dir: d, Names: free})
		}
	}
	for _, p := range v.nonRoot {
		if len(v.slotsFor(p)) == 0 {
			continue
		}
		v.renameSrcs = append(v.renameSrcs, p)
		if m[p].Kind == kindDir && kids[p] > 0 {
			v.renameSrcs = append(v.renameSrcs, p, p)
		}
	}
	for _, src := range v.nonRoot {
		for _, dst := range v.nonRoot {
			if src == dst {
				continue
			}
			se, de := m[src], m[dst]
			if se.Kind == kindDir {
				// a directory replaces only an empty directory that is not below it
				if de.Kind == kindDir && kids[dst] == 0 && !goUnder(dst, src) {
					v.overPairs = append(v.overPairs, [2]string{src, dst})
				}
			} else if de.Kind == kindFile || de.Kind == kindSymlink {
				v.overPairs = append(v.overPairs, [2]string{src, dst})
			}
		}
	}
	return v
}

// slotsFor returns the slots a rename of src can use: for a directory, not src itself and not below it.
func (v *goView) slotsFor(src string) []goSlot {
	if v.m[src].Kind != kindDir {
		return v.slots
	}
	var out []goSlot
	for _, s := range v.slots {
		if !goUnder(s.Dir, src) {
			out = append(out, s)
		}
	}
	return out
}

// kindBag returns the kinds the model offers a step, each repeated by its weight. remaining is how many steps the run may
// still apply: a shape draw needs three.
func (r *opsRun) kindBag(v *goView, remaining int) []opsKind {
	only := map[opsKind]bool{}
	for _, k := range r.Opts.OnlyKinds {
		only[k] = true
	}
	offered := func(k opsKind) bool {
		switch k {
		case opsCreateFile, opsMkdir, opsSymlink:
			return len(v.slots) > 0
		case opsWrite, opsTruncate:
			return len(v.writable) > 0
		case opsChmod:
			return !r.Opts.NoPermChanges && len(v.nonRoot) > 0
		case opsRemove:
			return len(v.removable) > 0
		case opsRename:
			return len(v.renameSrcs) > 0
		case opsRenameOver:
			return len(v.overPairs) > 0
		case opsShape158:
			return remaining >= 3 && len(v.files) >= 2
		default:
			return false
		}
	}
	var bag []opsKind
	for _, w := range goWeights {
		if !offered(w.kind) || (len(only) > 0 && !only[w.kind]) {
			continue
		}
		n := w.w
		if r.Opts.BiasRenameOver {
			n = w.bias
		}
		for i := 0; i < n; i++ {
			bag = append(bag, w.kind)
		}
	}
	return bag
}

// drawStep draws a step of a primitive kind that is valid in the model.
func (r *opsRun) drawStep(t *rapid.T, kind opsKind, v *goView) opsStep {
	switch kind {
	case opsCreateFile, opsMkdir, opsSymlink:
		slot := rapid.SampledFrom(v.slots).Draw(t, "slot")
		path := goJoin(slot.Dir, rapid.SampledFrom(slot.Names).Draw(t, "name"))
		st := opsStep{Kind: kind, Path: path}
		switch kind {
		case opsCreateFile:
			st.Mode = rapid.SampledFrom(r.fileModes()).Draw(t, "mode")
			st.Data = r.drawData(t, "data")
		case opsMkdir:
			st.Mode = rapid.SampledFrom(goDirModes).Draw(t, "mode")
		default:
			st.Target = goDrawTarget(t, path)
		}
		return st
	case opsWrite, opsTruncate:
		return r.drawOn(t, kind, rapid.SampledFrom(v.writable).Draw(t, "path"))
	case opsChmod:
		return r.drawOn(t, kind, rapid.SampledFrom(v.nonRoot).Draw(t, "path"))
	case opsRemove:
		return opsStep{Kind: kind, Path: rapid.SampledFrom(v.removable).Draw(t, "path")}
	case opsRename:
		src := rapid.SampledFrom(v.renameSrcs).Draw(t, "src")
		slot := rapid.SampledFrom(v.slotsFor(src)).Draw(t, "slot")
		return opsStep{Kind: kind, Path: src, To: goJoin(slot.Dir, rapid.SampledFrom(slot.Names).Draw(t, "name"))}
	case opsRenameOver:
		pair := rapid.SampledFrom(v.overPairs).Draw(t, "pair")
		return opsStep{Kind: kind, Path: pair[0], To: pair[1]}
	default:
		t.Fatalf("ops: cannot draw a step of kind %q", kind)
		return opsStep{}
	}
}

// drawOn draws the arguments of a write, truncate or chmod step on the existing entry at path.
func (r *opsRun) drawOn(t *rapid.T, kind opsKind, path string) opsStep {
	e := r.Model[path]
	st := opsStep{Kind: kind, Path: path}
	switch kind {
	case opsWrite:
		st.Write = rapid.SampledFrom(goWriteModes).Draw(t, "write.mode")
		st.Data = r.drawData(t, "write.data")
		if st.Write == opsWriteAt {
			st.Off = int64(rapid.IntRange(0, len(e.Data)).Draw(t, "write.offset"))
		}
	case opsTruncate:
		st.Size = int64(rapid.OneOf(rapid.Just(0), rapid.IntRange(0, len(e.Data)+64)).Draw(t, "truncate.size"))
	case opsChmod:
		if e.Kind == kindDir {
			st.Mode = rapid.SampledFrom(goDirModes).Draw(t, "chmod.mode")
		} else {
			st.Mode = rapid.SampledFrom(goFileModes).Draw(t, "chmod.mode")
		}
	}
	return st
}

// drawModify draws a write, truncate or chmod step on the regular file at path, whatever its mode: a file without
// owner-write can only be chmod-ed.
func (r *opsRun) drawModify(t *rapid.T, path string) opsStep {
	var kinds []opsKind
	if r.Model[path].Perm&0o200 != 0 {
		kinds = append(kinds, opsWrite, opsTruncate)
	}
	if !r.Opts.NoPermChanges {
		kinds = append(kinds, opsChmod)
	}
	if len(kinds) == 0 {
		t.Fatalf("ops: no way to modify %q (generator bug)", path)
	}
	return r.drawOn(t, rapid.SampledFrom(kinds).Draw(t, "modify.kind"), path)
}

// runShape draws and applies the shape of Requirement 15.8 on real files: modify P, rename a different regular file R over
// P, modify P again. R is a file that no step has touched when there is one. The three steps are ordinary steps of Steps,
// with Group set to opsGroupShape158.
func (r *opsRun) runShape(t *rapid.T, v *goView) {
	p := rapid.SampledFrom(v.files).Draw(t, "shape.P")
	var others, fresh []string
	for _, f := range v.files {
		if f == p {
			continue
		}
		others = append(others, f)
		if r.pristine[f] {
			fresh = append(fresh, f)
		}
	}
	pool := others
	if len(fresh) > 0 {
		pool = fresh
	}
	rr := rapid.SampledFrom(pool).Draw(t, "shape.R")
	r.Counters.Shape158++

	first := r.drawModify(t, p)
	first.Group = opsGroupShape158
	r.Apply(t, first)
	r.Apply(t, opsStep{Kind: opsRenameOver, Path: rr, To: p, Group: opsGroupShape158})
	second := r.drawModify(t, p)
	second.Group = opsGroupShape158
	r.Apply(t, second)
}

// ---------------------------------------------------------------------------------------------------------------------
// Replaying the undo log on the model
// ---------------------------------------------------------------------------------------------------------------------

// goReplayUndo undoes recs on a copy of final, newest first, with the per-record rules of Rollback (rollback.go), and
// returns the resulting tree and the number of file restores that found a regular file without owner-write at the path
// (the restores that need the permission override). pre returns the bytes of Pre_Image n. An undo that Rollback would
// fail returns an error naming the 1-based record.
func goReplayUndo(final treeSnapshot, recs []undoRecord, pre func(n uint64) (string, error)) (treeSnapshot, int, error) {
	m := goClone(final)
	needed := 0
	for i := len(recs) - 1; i >= 0; i-- {
		if err := goUndoOne(m, recs[i], pre, &needed); err != nil {
			return nil, needed, fmt.Errorf("record %d (%s %q): %w", i+1, recs[i].Kind, recs[i].Path+recs[i].From, err)
		}
	}
	return m, needed, nil
}

// goEnsureParents mirrors rollbackRun.ensureParent on the model: every absent directory above path is made, from the
// top down, with mode 0700. A parent that exists but is not a directory is an error, as the step's own call fails on
// it in Rollback.
func goEnsureParents(m treeSnapshot, path string) error {
	p := goParent(path)
	if p == "." {
		return nil
	}
	if e, ok := m[p]; ok {
		if e.Kind != kindDir {
			return fmt.Errorf("%q above %q is not a directory", p, path)
		}
		return nil
	}
	if err := goEnsureParents(m, p); err != nil {
		return err
	}
	m[p] = treeEntry{Kind: kindDir, Perm: 0o700}
	return nil
}

// goRemoveNonRecursive removes the entry at path from m the way Root.Remove does: a directory must be empty.
func goRemoveNonRecursive(m treeSnapshot, path string) error {
	if e, ok := m[path]; ok {
		if e.Kind == kindDir && goHasChildren(m, path) {
			return fmt.Errorf("remove %q: directory not empty", path)
		}
		delete(m, path)
	}
	return nil
}

func goUndoOne(m treeSnapshot, rec undoRecord, pre func(uint64) (string, error), needed *int) error {
	switch rec.Kind {
	case undoKindCreate:
		return goRemoveNonRecursive(m, rec.Path)

	case undoKindRename:
		_, fromThere := m[rec.From]
		_, toThere := m[rec.To]
		if fromThere || !toThere {
			return nil // Rollback renames back only when the source is absent and the target exists
		}
		if err := goEnsureParents(m, rec.From); err != nil {
			return fmt.Errorf("rename %q back: %w", rec.From, err)
		}
		goMove(m, rec.To, rec.From)
		return nil

	case undoKindModify, undoKindRemove:
		if rec.Mode == nil && rec.Type != undoTypeSymlink {
			return fmt.Errorf("record has no mode")
		}
		cur, there := m[rec.Path]
		switch rec.Type {
		case undoTypeFile:
			data, err := pre(*rec.Pre)
			if err != nil {
				return fmt.Errorf("Pre_Image %d: %w", *rec.Pre, err)
			}
			if uint64(len(data)) != *rec.Size {
				return fmt.Errorf("Pre_Image %d holds %d bytes and the record states %d", *rec.Pre, len(data), *rec.Size)
			}
			switch {
			case there && cur.Kind == kindFile:
				if cur.Perm&0o200 == 0 {
					*needed++
				}
			case there:
				if err := goRemoveNonRecursive(m, rec.Path); err != nil {
					return err
				}
				fallthrough
			default:
				if err := goEnsureParents(m, rec.Path); err != nil {
					return fmt.Errorf("restore %q: %w", rec.Path, err)
				}
			}
			m[rec.Path] = treeEntry{Kind: kindFile, Perm: os.FileMode(*rec.Mode) & 0o777, Data: data}

		case undoTypeDir:
			if there && cur.Kind != kindDir {
				if err := goRemoveNonRecursive(m, rec.Path); err != nil {
					return err
				}
				there = false
			}
			if !there {
				if err := goEnsureParents(m, rec.Path); err != nil {
					return fmt.Errorf("restore %q: %w", rec.Path, err)
				}
			}
			m[rec.Path] = treeEntry{Kind: kindDir, Perm: os.FileMode(*rec.Mode) & 0o777}

		case undoTypeSymlink:
			if there && cur.Kind == kindSymlink && cur.Target == rec.Target {
				return nil
			}
			if err := goRemoveNonRecursive(m, rec.Path); err != nil {
				return err
			}
			if err := goEnsureParents(m, rec.Path); err != nil {
				return fmt.Errorf("restore %q: %w", rec.Path, err)
			}
			m[rec.Path] = treeEntry{Kind: kindSymlink, Target: rec.Target}

		default:
			return fmt.Errorf("unknown entry type %q", rec.Type)
		}
		return nil
	}
	return fmt.Errorf("unknown record kind %q", rec.Kind)
}

// ---------------------------------------------------------------------------------------------------------------------
// Self-test of the generator
// ---------------------------------------------------------------------------------------------------------------------

// TestOpsGeneratorReachesEveryCase runs the generator for 100 checks in each of its modes. Every run finishes (the
// model equals the live tree, and replaying the undo log on the model gives the starting tree), the records of every
// step are what the hooks must write (CheckRecords), and every counter of opsCounters is non-zero in the total, so a
// property that depends on a case cannot pass vacuously.
func TestOpsGeneratorReachesEveryCase(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var total opsCounters
	modes := []struct {
		name string
		opts opsOpts
	}{
		{"default", opsOpts{}},
		{"bias rename-over", opsOpts{BiasRenameOver: true}},
	}
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			rapid.Check(t, func(rt *rapid.T) {
				run := runOps(rt, newOpsFixture(rt, outer), m.opts)
				run.CheckRecords(rt)
				if len(run.Steps) > 40 {
					rt.Fatalf("a run made %d steps, want at most 40", len(run.Steps))
				}
				total.Add(run.Counters)
			})
		})
	}
	for _, c := range total.Fields() {
		if c.Value == 0 {
			t.Errorf("counter %s is zero after the runs of every mode", c.Name)
		}
	}
}

// TestOpsGeneratorNoPermChanges checks that a run with NoPermChanges makes no chmod and has no file without
// owner-write, and that a run with MaxSteps -1 is only the starting tree.
func TestOpsGeneratorNoPermChanges(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	rapid.Check(t, func(rt *rapid.T) {
		run := runOps(rt, newOpsFixture(rt, outer), opsOpts{NoPermChanges: true})
		if run.Counters.Chmods != 0 || run.Counters.FilesWithoutOwnerWrite != 0 {
			rt.Fatalf("NoPermChanges run has %d chmod steps and %d files without owner-write", run.Counters.Chmods, run.Counters.FilesWithoutOwnerWrite)
		}
	})
	rapid.Check(t, func(rt *rapid.T) {
		run := runOps(rt, newOpsFixture(rt, outer), opsOpts{MaxSteps: -1})
		if len(run.Steps) != 0 || len(run.Records) != 0 {
			rt.Fatalf("MaxSteps -1 run has %d steps and %d records", len(run.Steps), len(run.Records))
		}
		requireEqualSnapshots(rt, "the tree of a run with no steps", run.Pre, run.Model)
	})
}
