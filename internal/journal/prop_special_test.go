//go:build darwin

package journal

// Property 21 checks Requirement 13 criterion 4: a hook that meets a FIFO or a Unix socket refuses it and does nothing
// else. Every check builds a project with 1 to 6 special files (FIFO or socket, at 1 to 3 components, some inside
// nested directories, with mode 0, 0600 or 0666), 0 to 3 regular files that are saved or created first so that the
// journal is not empty, an optional symlink that points at a FIFO, and a probe file. It then calls, for every special
// file and in a drawn order, BeforeModify, BeforeRemove, BeforeRename(src, special) and Created, once or twice over.
//
// Each of those calls runs through callWithin with the 2 second guard. A mutant that opens a FIFO before it looks at the
// type blocks in open(2) on a FIFO that nothing writes, so the guard fails the check and the run does not hang. After
// every call the test compares the whole observable state with the state just before it:
//
//   - the error satisfies errors.Is(err, ErrUnsupportedType);
//   - undo.jsonl and pre/ (no Pre_Image, no record), the other names in the Session_Dir and the project tree are
//     byte for byte as they were, and the tree snapshot never opens a FIFO or a socket;
//   - Remaining of the budget is as it was, so nothing was taken;
//   - the undo descriptor saw no Write and no Sync, and no Pre_Image fsync ran;
//   - the Entry_State of every path, the special one included, is as it was, and the next Pre_Image number is as it was.
//
// The st_size of a FIFO or a socket is 0 on macOS, also while a FIFO holds buffered bytes, so a take of the Stat size
// before the type check spends nothing and no test can see it. The test pins Remaining all the same: a take of any
// larger amount before the type check changes it, or fails with quota.ErrFull when the budget is exhausted. A tight
// budget (exactly what the saved regular files need) makes the second case common.
//
// After the specials, the symlink control is saved (a symlink is not special: BeforeModify, BeforeRemove or BeforeRename
// appends one symlink record with the stored target and opens nothing), no FIFO has a reader (a non-blocking open for
// writing gives ENXIO, so the journal leaked no descriptor), and the probe file is saved, which shows that none of the
// refusals latched the Journal. The undo log then holds exactly the records of the setup, the symlink and the probe, and
// none names a special file, and the budget holds exactly what the saved files cost.
//
// The coverage counters count, across the run, each case the property depends on, and the test fails when one was never
// reached. Every name here starts with "sp".

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pgregory.net/rapid"

	"airlock/internal/quota"
)

const (
	spMaxSpecials = 6
	spMaxControls = 3
	spMaxDepth    = 3
	spMaxData     = 48
	spMaxProbe    = 32
	spMaxExtra    = 300

	// spMissingSrc is the src of a BeforeRename that names nothing. It holds a '-', which the generated names never do.
	spMissingSrc = "no-such/entry"
)

var (
	spSpecialModes = []os.FileMode{0, 0o600, 0o666}
	spControlModes = []os.FileMode{0o600, 0o640, 0o644}
)

// spOp is a hook call of the property.
type spOp int

const (
	spOpModify spOp = iota
	spOpRemove
	spOpRename
	spOpCreated
	spOpCount
)

func (o spOp) String() string {
	switch o {
	case spOpModify:
		return "BeforeModify"
	case spOpRemove:
		return "BeforeRemove"
	case spOpRename:
		return "BeforeRename"
	case spOpCreated:
		return "Created"
	default:
		return fmt.Sprintf("spOp(%d)", int(o))
	}
}

// spCall makes one hook call. BeforeRename gets src as its source and rel as its target. It does not use a testing.TB,
// because callWithin runs it on its own goroutine.
func spCall(j *Journal, op spOp, rel, src string) error {
	switch op {
	case spOpModify:
		return j.BeforeModify(rel)
	case spOpRemove:
		return j.BeforeRemove(rel)
	case spOpRename:
		return j.BeforeRename(src, rel)
	case spOpCreated:
		return j.Created(rel)
	default:
		return fmt.Errorf("spCall: unknown op %d", int(op))
	}
}

// spAct is what the setup does to a regular control file before the specials are called.
type spAct int

const (
	spActNone spAct = iota
	spActModify
	spActCreated
)

// spFile is one entry of a layout.
type spFile struct {
	rel  string      // slash-separated path below the project
	mode os.FileMode // permission bits
	fifo bool        // a special file: FIFO when true, socket when false
	data []byte      // regular files only
	act  spAct       // regular controls only
}

func (f spFile) depth() int { return strings.Count(f.rel, "/") + 1 }

func (f spFile) kind() string {
	if f.fifo {
		return "FIFO"
	}
	return "socket"
}

// spLayout is the generated project of one check.
type spLayout struct {
	specials []spFile
	controls []spFile // regular files
	probe    spFile   // a regular file that the check saves last

	hasLink    bool
	linkRel    string
	linkTarget string // the stored target, relative, points at a special file
	linkToFifo bool
	linkOp     spOp
}

// allRels lists every path of the layout and one that does not exist: the choices for the src of a BeforeRename.
func (l spLayout) allRels() []string {
	var out []string
	for _, s := range l.specials {
		out = append(out, s.rel)
	}
	for _, c := range l.controls {
		out = append(out, c.rel)
	}
	if l.hasLink {
		out = append(out, l.linkRel)
	}
	return append(out, l.probe.rel, spMissingSrc)
}

// spAlloc hands out distinct project paths, so no path is a file and also the parent of another path.
type spAlloc struct {
	leaf map[string]bool
	dir  map[string]bool
}

// claim returns the path made of parts, with the last component and then the first component that conflicts with an
// earlier claim lengthened with 'z' until nothing conflicts. A conflict is a path that is already an entry, or a
// parent that is already an entry, or an entry that is already a parent.
func (a *spAlloc) claim(parts []string) string {
	parts = slices.Clone(parts)
	for {
		conflict := -1
		for k := 1; k <= len(parts); k++ {
			p := strings.Join(parts[:k], "/")
			if a.leaf[p] || (k == len(parts) && a.dir[p]) {
				conflict = k - 1
				break
			}
		}
		if conflict < 0 {
			break
		}
		parts[conflict] += "z"
	}
	for k := 1; k < len(parts); k++ {
		a.dir[strings.Join(parts[:k], "/")] = true
	}
	full := strings.Join(parts, "/")
	a.leaf[full] = true
	return full
}

// spDrawLayout draws the project of one check. tight makes the probe an empty file, so that a budget sized by
// spBudgetLimit with no extra bytes is exhausted once the setup has saved its files, and the probe still fits (a take
// of 0 bytes is granted by an exhausted budget).
func spDrawLayout(rt *rapid.T, tight bool) spLayout {
	alloc := spAlloc{leaf: map[string]bool{}, dir: map[string]bool{}}
	name := rapid.OneOf(rapid.SampledFrom([]string{"a", "b", "cd", "src", "lib"}), rapid.StringMatching(`[a-z]{1,8}`))
	rel := func(label string) string {
		depth := rapid.IntRange(1, spMaxDepth).Draw(rt, label+" depth")
		parts := make([]string, depth)
		for i := range parts {
			parts[i] = name.Draw(rt, label+" name")
		}
		return alloc.claim(parts)
	}

	var l spLayout
	for i, n := 0, rapid.IntRange(1, spMaxSpecials).Draw(rt, "specials"); i < n; i++ {
		l.specials = append(l.specials, spFile{
			rel:  rel("special"),
			fifo: rapid.Bool().Draw(rt, "fifo"),
			mode: rapid.SampledFrom(spSpecialModes).Draw(rt, "special mode"),
		})
	}
	for i, n := 0, rapid.IntRange(0, spMaxControls).Draw(rt, "controls"); i < n; i++ {
		l.controls = append(l.controls, spFile{
			rel:  rel("control"),
			mode: rapid.SampledFrom(spControlModes).Draw(rt, "control mode"),
			data: rapid.SliceOfN(rapid.Byte(), 0, spMaxData).Draw(rt, "control data"),
			act:  rapid.SampledFrom([]spAct{spActNone, spActModify, spActCreated}).Draw(rt, "control act"),
		})
	}
	if rapid.Bool().Draw(rt, "link") {
		l.hasLink = true
		l.linkRel = rel("link")
		l.linkOp = rapid.SampledFrom([]spOp{spOpModify, spOpRemove, spOpRename}).Draw(rt, "link op")
		target := l.specials[0]
		for _, s := range l.specials {
			if s.fifo {
				target = s
				break
			}
		}
		rp, err := filepath.Rel(path.Dir(l.linkRel), target.rel)
		if err != nil {
			rt.Fatalf("relative target of %q to %q: %v", l.linkRel, target.rel, err)
		}
		l.linkTarget, l.linkToFifo = filepath.ToSlash(rp), target.fifo
	}
	l.probe = spFile{rel: rel("probe"), mode: 0o600}
	if !tight {
		l.probe.data = rapid.SliceOfN(rapid.Byte(), 0, spMaxProbe).Draw(rt, "probe data")
	}
	return l
}

// spBudgetLimit returns the limit that holds exactly the regular files that the check saves (the controls that the
// setup saves, and the probe), plus extra bytes. It is at least 1, because a limit of 0 makes quota.New return an
// unlimited budget.
func spBudgetLimit(l spLayout, extra int64) int64 {
	limit := extra + int64(len(l.probe.data))
	for _, c := range l.controls {
		if c.act == spActModify {
			limit += int64(len(c.data))
		}
	}
	return max(limit, 1)
}

// spBuild creates the entries of l in project and returns the host paths of the FIFOs.
func spBuild(rt *rapid.T, project string, l spLayout) (fifos []string) {
	rt.Helper()
	for _, s := range l.specials {
		if s.fifo {
			fifos = append(fifos, addFifo(rt, project, s.rel, s.mode))
		} else {
			addSocket(rt, project, s.rel, s.mode)
		}
	}
	for _, c := range l.controls {
		addFile(rt, project, c.rel, c.data, c.mode)
	}
	if l.hasLink {
		addSymlink(rt, project, l.linkRel, l.linkTarget)
	}
	addFile(rt, project, l.probe.rel, l.probe.data, l.probe.mode)
	return fifos
}

// spUnblockFifos opens and closes, without blocking, the write end of each FIFO until the Journal's lock is free, when
// the check has failed. A save that blocked in open(2) on a FIFO (a mutant that opens one) holds the lock, and the
// fixture cleanup would wait on it for ever; a reader that waits makes the write-side open succeed and lets it finish.
// It does nothing when the check passed. Register it after the fixture, so that it runs before the fixture's cleanup.
// hkUnblockFifos does the same for a *testing.T.
func spUnblockFifos(tb testTB, fx *journalFixture, fifos []string) {
	tb.Cleanup(func() {
		if !tb.Failed() {
			return
		}
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if fx.J.mu.TryLock() {
				fx.J.mu.Unlock()
				return
			}
			for _, abs := range fifos {
				if fd, err := unix.Open(abs, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err == nil {
					unix.Close(fd)
				}
			}
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------------
// Observations
// ---------------------------------------------------------------------------------------------------------------------

// spObs is everything the property can see of a journal fixture.
type spObs struct {
	sess     sessionSnapshot       // undo.jsonl, pre/ and every other name in the Session_Dir
	tree     treeSnapshot          // the project
	state    map[string]entryState // the Entry_State of every tracked path
	rem      int64                 // Remaining of the budget
	limited  bool
	writes   int // Write calls on the undo descriptor
	syncs    int // Sync calls on the undo descriptor
	preSyncs int // Pre_Image fsyncs
	nextPre  uint64
}

func spNextPre(j *Journal) uint64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.nextPre
}

func spObserve(rt *rapid.T, fx *journalFixture, budget *quota.Budget, syncs *syncCounter) spObs {
	rt.Helper()
	rem, limited := budget.Remaining()
	return spObs{
		sess:     snapshotSession(rt, fx.Session),
		tree:     snapshotTree(rt, fx.Project),
		state:    dumpState(fx.J),
		rem:      rem,
		limited:  limited,
		writes:   fx.Undo.Writes(),
		syncs:    fx.Undo.Syncs(),
		preSyncs: syncs.Count(),
		nextPre:  spNextPre(fx.J),
	}
}

// spRequireSame fails the check unless a and b are the same observation.
func spRequireSame(rt *rapid.T, desc string, a, b spObs) {
	rt.Helper()
	requireEqualSnapshots(rt, desc+": the Session_Dir (undo log, pre/)", a.sess, b.sess)
	requireEqualSnapshots(rt, desc+": the project tree", a.tree, b.tree)
	if !maps.Equal(a.state, b.state) {
		rt.Fatalf("%s: the Entry_State changed: %v -> %v", desc, a.state, b.state)
	}
	if a.rem != b.rem || a.limited != b.limited {
		rt.Fatalf("%s: the budget changed: Remaining %d (limited %v) -> %d (limited %v)", desc, a.rem, a.limited, b.rem, b.limited)
	}
	if a.writes != b.writes || a.syncs != b.syncs {
		rt.Fatalf("%s: the undo descriptor saw %d Write and %d Sync calls", desc, b.writes-a.writes, b.syncs-a.syncs)
	}
	if a.preSyncs != b.preSyncs {
		rt.Fatalf("%s: %d Pre_Image fsyncs ran", desc, b.preSyncs-a.preSyncs)
	}
	if a.nextPre != b.nextPre {
		rt.Fatalf("%s: the next Pre_Image number moved from %d to %d", desc, a.nextPre, b.nextPre)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Coverage
// ---------------------------------------------------------------------------------------------------------------------

// spCoverage counts the cases that the property depends on across the whole run.
type spCoverage struct {
	fifo, socket        atomic.Int64 // special files refused, by type
	nested              atomic.Int64 // a refused special file below a directory (2 or 3 components)
	deep                atomic.Int64 // a refused special file of 3 components
	mode0               atomic.Int64 // a refused special file with mode 0
	openableFifo        atomic.Int64 // a refused FIFO that the owner can open, which a mutant that opens it blocks on
	modify, remove      atomic.Int64 // refusals by hook
	rename, created     atomic.Int64
	repeated            atomic.Int64 // a second refusal of the same path and hook in one check
	nonEmptyLog         atomic.Int64 // a refusal while undo.jsonl held at least one record
	limited, unlimited  atomic.Int64 // checks by budget
	exhausted           atomic.Int64 // a refusal while a limited budget had nothing left
	controlSaved        atomic.Int64 // regular files saved before the specials
	controlCreated      atomic.Int64 // regular files recorded as created before the specials
	link, linkToFifo    atomic.Int64 // the symlink control, and the one that points at a FIFO
	linkModify          atomic.Int64
	linkRemove          atomic.Int64
	linkRename          atomic.Int64
	probeNonEmpty       atomic.Int64 // the probe saved a file with bytes, so the budget moved
	renameSrcIsSpecial  atomic.Int64 // BeforeRename whose src is a special file
	renameSrcMissing    atomic.Int64 // BeforeRename whose src does not exist
	renameSrcRegularCtl atomic.Int64 // BeforeRename whose src is a regular file
}

func (c *spCoverage) require(t *testing.T) {
	t.Helper()
	for _, g := range []struct {
		name string
		n    *atomic.Int64
	}{
		{"a FIFO refused", &c.fifo},
		{"a socket refused", &c.socket},
		{"a nested special file refused", &c.nested},
		{"a special file of 3 components refused", &c.deep},
		{"a mode 0 special file refused", &c.mode0},
		{"a FIFO that the owner can open refused (the blocking case)", &c.openableFifo},
		{"BeforeModify refused", &c.modify},
		{"BeforeRemove refused", &c.remove},
		{"BeforeRename with a special target refused", &c.rename},
		{"Created refused", &c.created},
		{"the same call refused twice in one check", &c.repeated},
		{"a refusal with records already in the undo log", &c.nonEmptyLog},
		{"a limited budget", &c.limited},
		{"a nil budget", &c.unlimited},
		{"a refusal with an exhausted limited budget", &c.exhausted},
		{"a regular file saved before the specials", &c.controlSaved},
		{"a regular file recorded as created before the specials", &c.controlCreated},
		{"a symlink control", &c.link},
		{"a symlink control that points at a FIFO", &c.linkToFifo},
		{"a symlink saved by BeforeModify", &c.linkModify},
		{"a symlink saved by BeforeRemove", &c.linkRemove},
		{"a symlink saved by BeforeRename", &c.linkRename},
		{"a probe with bytes", &c.probeNonEmpty},
		{"BeforeRename with a special src", &c.renameSrcIsSpecial},
		{"BeforeRename with a missing src", &c.renameSrcMissing},
		{"BeforeRename with a regular src", &c.renameSrcRegularCtl},
	} {
		if g.n.Load() == 0 {
			t.Errorf("the run never reached the case %q", g.name)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// The property
// ---------------------------------------------------------------------------------------------------------------------

// Feature: quota-audit-journal, Property 21: Special files are always refused
//
// **Validates: Requirements 13.4**
func TestProp21SpecialFilesRefused(t *testing.T) {
	isolateEnv(t)
	syncs := noSync(t)
	outer := t.TempDir()
	var cov spCoverage

	rapid.Check(t, func(rt *rapid.T) {
		spCheck(rt, outer, syncs, &cov)
	})
	if t.Failed() {
		return
	}
	cov.require(t)
}

// spCheck is one check: a fresh Journal over a generated project, the special files refused, and the follow-up.
func spCheck(rt *rapid.T, outer string, syncs *syncCounter, cov *spCoverage) {
	limitedBudget := rapid.Bool().Draw(rt, "limited")
	tight := limitedBudget && rapid.Bool().Draw(rt, "tight")
	l := spDrawLayout(rt, tight)

	var budget *quota.Budget
	var limit int64
	if limitedBudget {
		extra := int64(0)
		if !tight {
			extra = rapid.Int64Range(0, spMaxExtra).Draw(rt, "extra")
		}
		limit = spBudgetLimit(l, extra)
		budget = quota.New(limit)
		cov.limited.Add(1)
	} else {
		cov.unlimited.Add(1)
	}
	fx := newJournalIn(rt, freshDir(rt, outer), journalOpts{budget: budget, noUndoSync: true})
	fifos := spBuild(rt, fx.Project, l)
	spUnblockFifos(rt, fx, fifos)

	// Setup: regular files that are saved or recorded as created, so the journal and the state are not empty.
	spent, setupRecords := int64(0), 0
	for _, c := range l.controls {
		var err error
		switch c.act {
		case spActModify:
			err = callWithin(rt, guardTimeout, func() error { return fx.J.BeforeModify(c.rel) })
			spent += int64(len(c.data))
			cov.controlSaved.Add(1)
		case spActCreated:
			err = callWithin(rt, guardTimeout, func() error { return fx.J.Created(c.rel) })
			cov.controlCreated.Add(1)
		default:
			continue
		}
		if err != nil {
			rt.Fatalf("setup: %v of the regular file %q = %v, want nil", c.act, c.rel, err)
		}
		setupRecords++
	}

	// The special files.
	srcs := l.allRels()
	special := map[string]bool{}
	for _, s := range l.specials {
		special[s.rel] = true
	}
	cur := spObserve(rt, fx, budget, syncs)
	rounds := rapid.IntRange(1, 2).Draw(rt, "rounds")
	for round := 0; round < rounds; round++ {
		for _, s := range l.specials {
			for _, op := range spDrawOrder(rt) {
				src := srcs[rapid.IntRange(0, len(srcs)-1).Draw(rt, "rename src")]
				cur = spRefuse(rt, fx, budget, syncs, cov, cur, s, op, src, special, round > 0)
			}
		}
	}

	// A symlink to a special file is a symlink: it is saved, and nothing is opened.
	linkRecords := 0
	if l.hasLink {
		cur = spLink(rt, fx, budget, syncs, cov, cur, l)
		linkRecords = 1
	}

	// No refusal left a descriptor on a FIFO.
	spRequireNoReader(rt, fx.Project, l)

	// No refusal latched the Journal: the probe file is saved, and the budget is exactly what the saved files cost.
	spProbe(rt, fx, budget, syncs, cov, cur, l)
	spent += int64(len(l.probe.data))
	if budget != nil {
		rem, limited := budget.Remaining()
		if !limited || rem != limit-spent {
			rt.Fatalf("at the end Remaining = %d (limited %v), want %d: %d bytes of %d spent on the regular files only", rem, limited, limit-spent, spent, limit)
		}
	}

	// The log holds the setup, the symlink and the probe, and no record names a special file.
	recs := readUndo(rt, fx.J)
	if want := setupRecords + linkRecords + 1; len(recs) != want {
		rt.Fatalf("undo.jsonl holds %d records, want %d (setup %d, symlink %d, probe 1)", len(recs), want, setupRecords, linkRecords)
	}
	for i, rec := range recs {
		for _, p := range []string{rec.Path, rec.From, rec.To} {
			if special[p] {
				rt.Fatalf("record %d (%+v) names the special file %q", i+1, rec, p)
			}
		}
	}
}

func (a spAct) String() string {
	switch a {
	case spActModify:
		return "BeforeModify"
	case spActCreated:
		return "Created"
	default:
		return "no call"
	}
}

// spDrawOrder draws a random order of the four hook calls.
func spDrawOrder(rt *rapid.T) []spOp {
	ops := make([]spOp, spOpCount)
	for i := range ops {
		ops[i] = spOp(i)
	}
	for i := len(ops) - 1; i > 0; i-- {
		k := rapid.IntRange(0, i).Draw(rt, "swap")
		ops[i], ops[k] = ops[k], ops[i]
	}
	return ops
}

// spRefuse calls op on the special file s and requires the refusal and an unchanged world. It returns the observation
// after the call. repeat is true from the second round on, when the same call was already refused once.
func spRefuse(rt *rapid.T, fx *journalFixture, budget *quota.Budget, syncs *syncCounter, cov *spCoverage, before spObs,
	s spFile, op spOp, src string, special map[string]bool, repeat bool) spObs {
	rt.Helper()
	desc := fmt.Sprintf("%v of the %s %q (mode %04o)", op, s.kind(), s.rel, s.mode)
	if op == spOpRename {
		desc = fmt.Sprintf("BeforeRename(%q, %q) of the %s (mode %04o)", src, s.rel, s.kind(), s.mode)
	}

	err := callWithin(rt, guardTimeout, func() error { return spCall(fx.J, op, s.rel, src) })
	if !errors.Is(err, ErrUnsupportedType) {
		rt.Fatalf("%s = %v, want an error wrapping ErrUnsupportedType", desc, err)
	}
	after := spObserve(rt, fx, budget, syncs)
	spRequireSame(rt, desc, before, after)
	if got := stateOf(fx.J, s.rel); got != stateNone {
		rt.Fatalf("%s: refused, but the Entry_State is %v, want none", desc, got)
	}

	if s.fifo {
		cov.fifo.Add(1)
		if s.mode&0o400 != 0 {
			cov.openableFifo.Add(1)
		}
	} else {
		cov.socket.Add(1)
	}
	if s.depth() > 1 {
		cov.nested.Add(1)
	}
	if s.depth() == spMaxDepth {
		cov.deep.Add(1)
	}
	if s.mode == 0 {
		cov.mode0.Add(1)
	}
	switch op {
	case spOpModify:
		cov.modify.Add(1)
	case spOpRemove:
		cov.remove.Add(1)
	case spOpRename:
		cov.rename.Add(1)
		switch {
		case special[src]:
			cov.renameSrcIsSpecial.Add(1)
		case src == spMissingSrc:
			cov.renameSrcMissing.Add(1)
		default:
			cov.renameSrcRegularCtl.Add(1)
		}
	case spOpCreated:
		cov.created.Add(1)
	}
	if repeat {
		cov.repeated.Add(1)
	}
	if strings.Contains(before.sess.Undo, "\n") {
		cov.nonEmptyLog.Add(1)
	}
	if before.limited && before.rem == 0 {
		cov.exhausted.Add(1)
	}
	return after
}

// spLink calls the drawn hook on the symlink control. The symlink points at a special file, but it is a symlink: the
// call returns nil, appends one symlink record with the stored target, creates no Pre_Image, takes nothing from the
// budget, fsyncs the undo log once, and changes nothing in the project. The Entry_State is saved after BeforeModify and
// none after BeforeRemove and BeforeRename, which drop it. The call is guarded, so a save that follows the link into a
// FIFO fails the check and does not hang it.
func spLink(rt *rapid.T, fx *journalFixture, budget *quota.Budget, syncs *syncCounter, cov *spCoverage, before spObs, l spLayout) spObs {
	rt.Helper()
	desc := fmt.Sprintf("%v of the symlink %q -> %q", l.linkOp, l.linkRel, l.linkTarget)

	err := callWithin(rt, guardTimeout, func() error { return spCall(fx.J, l.linkOp, l.linkRel, spMissingSrc) })
	if err != nil {
		rt.Fatalf("%s = %v, want nil: a symlink is not a special file", desc, err)
	}
	after := spObserve(rt, fx, budget, syncs)

	kind, wantState := undoKindModify, stateSaved
	if l.linkOp != spOpModify {
		kind, wantState = undoKindRemove, stateNone
	}
	spRequireRecord(rt, desc, before.sess, after.sess, undoRecord{Kind: kind, Path: l.linkRel, Type: undoTypeSymlink, Target: l.linkTarget})
	if got := stateOf(fx.J, l.linkRel); got != wantState {
		rt.Fatalf("%s: the Entry_State is %v, want %v", desc, got, wantState)
	}
	if len(after.sess.Pre) != len(before.sess.Pre) || after.nextPre != before.nextPre || after.preSyncs != before.preSyncs {
		rt.Fatalf("%s: a symlink save made a Pre_Image (pre/ %d -> %d files, next number %d -> %d)",
			desc, len(before.sess.Pre), len(after.sess.Pre), before.nextPre, after.nextPre)
	}
	if after.rem != before.rem || after.limited != before.limited {
		rt.Fatalf("%s: a symlink save took %d bytes from the budget", desc, before.rem-after.rem)
	}
	if after.writes != before.writes+1 || after.syncs != before.syncs+1 {
		rt.Fatalf("%s: %d Write and %d Sync calls on the undo log, want 1 and 1", desc, after.writes-before.writes, after.syncs-before.syncs)
	}
	requireEqualSnapshots(rt, desc+": the project tree", before.tree, after.tree)

	cov.link.Add(1)
	if l.linkToFifo {
		cov.linkToFifo.Add(1)
	}
	switch l.linkOp {
	case spOpModify:
		cov.linkModify.Add(1)
	case spOpRemove:
		cov.linkRemove.Add(1)
	default:
		cov.linkRename.Add(1)
	}
	return after
}

// spProbe saves the probe file, which no refusal may have prevented: the call returns nil, the Entry_State is saved, one
// modify record with the next Pre_Image number is appended, pre/ gains that Pre_Image, and the budget drops by the size.
func spProbe(rt *rapid.T, fx *journalFixture, budget *quota.Budget, syncs *syncCounter, cov *spCoverage, before spObs, l spLayout) {
	rt.Helper()
	p := l.probe
	desc := fmt.Sprintf("BeforeModify of the probe %q (%d bytes) after the refusals", p.rel, len(p.data))

	err := callWithin(rt, guardTimeout, func() error { return fx.J.BeforeModify(p.rel) })
	if err != nil {
		rt.Fatalf("%s = %v, want nil: a refusal must not latch the Journal", desc, err)
	}
	after := spObserve(rt, fx, budget, syncs)

	mode, size, num := uint32(p.mode.Perm()), uint64(len(p.data)), before.nextPre
	spRequireRecord(rt, desc, before.sess, after.sess, undoRecord{Kind: undoKindModify, Path: p.rel, Type: undoTypeFile, Mode: &mode, Size: &size, Pre: &num})
	if got := stateOf(fx.J, p.rel); got != stateSaved {
		rt.Fatalf("%s: the Entry_State is %v, want saved", desc, got)
	}
	pre, ok := after.sess.Pre[preName(num)]
	if len(after.sess.Pre) != len(before.sess.Pre)+1 || !ok || pre.Kind != kindFile || pre.Size != int64(size) {
		rt.Fatalf("%s: pre/ holds %d files (was %d), and pre/%s is %v (present %v), want one new file of %d bytes",
			desc, len(after.sess.Pre), len(before.sess.Pre), preName(num), pre, ok, size)
	}
	if after.rem != before.rem-int64(size) && after.limited {
		rt.Fatalf("%s: Remaining %d -> %d, want a drop of %d", desc, before.rem, after.rem, size)
	}
	if after.nextPre != num+1 {
		rt.Fatalf("%s: the next Pre_Image number is %d, want %d", desc, after.nextPre, num+1)
	}
	if len(p.data) > 0 {
		cov.probeNonEmpty.Add(1)
	}
}

// spRequireRecord fails the check unless the undo log gained exactly one line, and that line is the canonical encoding
// of want.
func spRequireRecord(rt *rapid.T, desc string, before, after sessionSnapshot, want undoRecord) {
	rt.Helper()
	line, err := encodeUndo(want)
	if err != nil {
		rt.Fatalf("%s: the expected record %+v does not encode: %v", desc, want, err)
	}
	if !strings.HasPrefix(after.Undo, before.Undo) {
		rt.Fatalf("%s: undo.jsonl did not keep its earlier bytes", desc)
	}
	if tail := after.Undo[len(before.Undo):]; tail != string(line) {
		rt.Fatalf("%s: undo.jsonl gained %q, want exactly %q", desc, tail, line)
	}
}

// spRequireNoReader fails the check when a FIFO that the owner can write to has a reader. A non-blocking open for
// writing fails with ENXIO when nothing has the FIFO open for reading, so a descriptor that a hook opened on it and
// kept would show here. The open that succeeds is closed at once.
func spRequireNoReader(rt *rapid.T, project string, l spLayout) {
	rt.Helper()
	for _, s := range l.specials {
		if !s.fifo || s.mode&0o200 == 0 {
			continue
		}
		abs := filepath.Join(project, filepath.FromSlash(s.rel))
		fd, err := unix.Open(abs, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err == nil {
			unix.Close(fd)
			rt.Fatalf("the FIFO %q has a reader after the refusals: a hook left it open", s.rel)
		}
		if !errors.Is(err, unix.ENXIO) {
			rt.Fatalf("non-blocking open of the FIFO %q for writing = %v, want ENXIO (no reader)", s.rel, err)
		}
	}
}
