//go:build darwin

package journal

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"pgregory.net/rapid"

	"airlock/internal/capfs"
	"airlock/internal/quota"
)

// Property 27 checks that the sentinels of capfs stay visible through the Journal's own wrapping (Requirement 16
// criterion 6): when the Capfs_Root refuses a path and a hook returns an error because of it, errors.Is on that error
// is true for every sentinel capfs gave, and for none that capfs did not give.
//
// What the property does. Each check builds a project with a chain of 1 to 4 real directories, a real file at every
// level of the chain, and one symlink at every level (the root included). A link's target is drawn from six kinds: a
// directory inside the project, the Session_Dir (absolute), /tmp, the Session_Dir by a relative path that climbs out of
// the project, a missing target, and the file next to the link. Then it generates 2 to 5 hostile paths and sends each
// through every hook, in a drawn order. The first path of every check is a symlink in a middle component at the deepest
// level, so every check reaches a deep walk. The path classes are:
//
//	middle link    <dirs>/<link>/<names>        (a), the symlink is not the last component
//	dot-dot        ../x, a/../../x, a/.., ..    (b)
//	absolute       /etc/passwd, /, the absolute host path of a real file in the project, the Session_Dir
//	NUL            a NUL byte, also after the name of a real file
//	dot            ., ./a, a/., a/./b
//	empty          the empty string
//	empty comp.    a/, a//b
//	combination    a defect from several classes in one path (a link then .., .. then a link, ...)
//	not a dir      <real file>/x, which capfs refuses with ENOTDIR and no sentinel
//	absent         a missing final or middle component: capfs reports ENOENT, which is not a refusal
//
// The expected sentinel is never written down. Before each call the test asks capfs itself, with the same Root method
// the hook uses first (Stat; for the empty path, which Stat accepts as the root itself, Readlink, which wants a name).
// The result is cerr. A hook that must fail then has to return an error err such that, for each of the eight capfs
// sentinels, errors.Is(err, s) equals errors.Is(cerr, s); err's chain reaches each sentinel in cerr; err's text holds
// the hook name and the text of cerr; and the operating-system error inside cerr (ELOOP, ENOTDIR, ENOENT) is still
// found in err. The sentinel Is-test goes in both directions, so a hook that turns ErrSymlink into ErrNotExist, or that
// invents ErrEscapes, fails.
//
// A hook returns nil, with nothing changed, for a missing entry when it is BeforeRemove or BeforeRename's target
// (Requirement 14, a missing entry is not an error there). That is not a capfs refusal, and the test keeps it as a
// control: Requirement 16 criterion 6 applies only when capfs returned an error and the Journal returned an error
// because of it. BeforeRename's src is ignored, so BeforeRename(bad, absent) must equal BeforeRemove(absent): nil.
//
// Every failed call must also leave everything as it was (Requirement 23 criterion 5): the project tree, undo.jsonl,
// the pre/ listing, the Remaining of the budget, the state trie, the next Pre_Image number, and the number of Write and
// Sync calls on the undo descriptor. The Journal must not latch. After the hostile paths, four controls run with good
// paths and must succeed and record what they should: BeforeModify of a real file, BeforeRemove of an absent path,
// BeforeRename onto a real file, and Created of a directory. Together they show that no refusal latched the Journal and
// that the checks above are not vacuous.
//
// Renamed is the one hook that is out of the sentinel check. It makes no capfs call (it appends a record of two strings
// and moves state), so no capfs sentinel can come out of it, and a test of "the sentinel survives" has nothing to
// find. The property still sends every hostile path through Renamed, as src and as dst, and asserts the opposite: the
// error is nil exactly when the record encodes, and otherwise an encode error; in no case does errors.Is hold for a
// capfs sentinel. A nil return appends exactly one line, with one Write and no fsync, and changes nothing else.
//
// The coverage counters count, across the run, each hook, each path class, each link kind, a link that points outside
// the root, a path that walks three or more real directories before it fails, and each sentinel that capfs gave for the
// class that is supposed to give it. The test fails when any is zero.
//
// Every name here starts with "ce", so it cannot collide with the other test files of the package.

// ceHook is a Journal call that the property makes with a hostile path.
type ceHook int

const (
	ceModify     ceHook = iota // BeforeModify(bad)
	ceRemove                   // BeforeRemove(bad)
	ceRenameDst                // BeforeRename(good src, bad dst)
	ceRenameSrc                // BeforeRename(bad src, absent dst): src is ignored
	ceCreated                  // Created(bad)
	ceRenamedSrc               // Renamed(bad src, good dst): no capfs call
	ceRenamedDst               // Renamed(good src, bad dst): no capfs call
	ceHookCount
)

var ceHookNames = [ceHookCount]string{
	"BeforeModify(bad)", "BeforeRemove(bad)", "BeforeRename(good, bad)", "BeforeRename(bad, absent)", "Created(bad)",
	"Renamed(bad, good)", "Renamed(good, bad)",
}

// ceOpNames are the names that the hooks put into their error text (the op constant of each method in hooks.go).
var ceOpNames = [ceHookCount]string{
	"before modify", "before remove", "before rename", "before rename", "created", "renamed", "renamed",
}

// ceAllHooks is every hook, for the drawn order of the calls.
var ceAllHooks = []ceHook{ceModify, ceRemove, ceRenameDst, ceRenameSrc, ceCreated, ceRenamedSrc, ceRenamedDst}

// ceRemoveLike reports whether the hook is BeforeRemove or the BeforeRename that equals it. These return nil for a
// missing entry.
func ceRemoveLike(h ceHook) bool { return h == ceRemove || h == ceRenameDst || h == ceRenameSrc }

// ceClass is the class of a hostile path.
type ceClass int

const (
	ceMiddleLink  ceClass = iota // a symlink in a middle component
	ceDotDot                     // a ".." component
	ceAbsolute                   // a leading "/"
	ceNul                        // a NUL byte
	ceDot                        // a "." component
	ceEmpty                      // the empty string
	ceEmptyComp                  // an empty component: "a/" or "a//b"
	ceCombo                      // defects of several classes in one path
	ceNotDir                     // a real file as a middle component: ENOTDIR, no sentinel
	ceAbsentEntry                // a missing component: ENOENT, not a refusal
	ceClassCount
)

var ceClassNames = [ceClassCount]string{
	"a symlink in a middle component", "a .. component", "an absolute path", "a NUL byte", "a . component",
	"the empty path", "an empty component", "a combination of defects", "a regular file as a middle component",
	"a missing entry",
}

// ceLinkKind says where a symlink of the fixture points.
type ceLinkKind int

const (
	ceLinkInside   ceLinkKind = iota // the absolute host path of a directory inside the project
	ceLinkSession                    // the absolute host path of the Session_Dir, outside the project
	ceLinkTmp                        // /tmp, outside the project
	ceLinkRelOut                     // a relative path that climbs out of the project to the Session_Dir
	ceLinkDangling                   // a target that does not exist
	ceLinkFile                       // the real file next to the link
	ceLinkKindCount
)

var ceLinkKindNames = [ceLinkKindCount]string{
	"a link to a directory inside the project", "a link to the Session_Dir", "a link to /tmp",
	"a relative link out of the project", "a dangling link", "a link to a file",
}

// outside reports whether the link points outside the project root.
func (k ceLinkKind) outside() bool { return k == ceLinkSession || k == ceLinkTmp || k == ceLinkRelOut }

// ceCapfsSentinels are the sentinels of capfs. For each of them the Journal's error must agree with capfs's.
var ceCapfsSentinels = []struct {
	name string
	err  error
}{
	{"capfs.ErrEscapes", capfs.ErrEscapes},
	{"capfs.ErrInvalidPath", capfs.ErrInvalidPath},
	{"capfs.ErrSymlink", capfs.ErrSymlink},
	{"capfs.ErrClosed", capfs.ErrClosed},
	{"capfs.ErrFlags", capfs.ErrFlags},
	{"capfs.ErrNotRegular", capfs.ErrNotRegular},
	{"capfs.ErrTooLarge", capfs.ErrTooLarge},
	{"capfs.ErrSelfTest", capfs.ErrSelfTest},
}

// ceBudget is the Pre_Image budget. It is limited, so Remaining shows every byte that a hook takes, and it is large
// enough that no control save is refused.
const ceBudget = 1 << 20

// ceNameGen draws a name of 1 to 3 lower-case ASCII letters, because APFS is case-insensitive (Decision D-13).
var ceNameGen = rapid.StringOfN(rapid.RuneFrom([]rune("abcdefgh")), 1, 3, -1)

// ceLink is a symlink of the fixture.
type ceLink struct {
	name string
	kind ceLinkKind
}

// ceLayout is the project of one check. The chain is chain[0]/chain[1]/.../chain[n-1]. A level L from 0 to n is the
// directory parent(L), which is the root for L == 0 and chain[:L] joined otherwise. Every level holds one regular file
// named fname and one symlink links[L].
type ceLayout struct {
	n       int
	chain   []string
	fname   string   // the name of the real file that every level holds
	absent  string   // a name that nothing in the project has
	extra   []string // two more names for the tails of paths
	links   []ceLink // links[L] lives in parent(L)
	data    map[string][]byte
	project string
	session string
}

// parent returns the slash-separated path of the directory at level, "" for the root.
func (l *ceLayout) parent(level int) string { return strings.Join(l.chain[:level], "/") }

// at returns the path of name inside the directory at level.
func (l *ceLayout) at(level int, name string) string {
	if level == 0 {
		return name
	}
	return l.parent(level) + "/" + name
}

// pool lists the names that a hostile path may be built from.
func (l *ceLayout) pool() []string {
	p := slices.Clone(l.chain)
	p = append(p, l.fname, l.absent)
	p = append(p, l.extra...)
	return append(p, "undo.jsonl", "pre", "000001")
}

// linkNames lists the names of the symlinks.
func (l *ceLayout) linkNames() []string {
	out := make([]string, len(l.links))
	for i, k := range l.links {
		out[i] = k.name
	}
	return out
}

// linkTarget returns the stored target of a link of the given kind that lives at level.
func (l *ceLayout) linkTarget(kind ceLinkKind, level int) string {
	switch kind {
	case ceLinkInside:
		return filepath.Join(l.project, l.chain[0])
	case ceLinkSession:
		return l.session
	case ceLinkTmp:
		return "/tmp"
	case ceLinkRelOut:
		return strings.Repeat("../", level+1) + filepath.Base(l.session)
	case ceLinkDangling:
		return "nowhere"
	default:
		return l.fname
	}
}

// ceBuildLayout draws and builds the project of one check inside fx.Project.
func ceBuildLayout(rt *rapid.T, fx *journalFixture) *ceLayout {
	rt.Helper()
	n := rapid.IntRange(1, 4).Draw(rt, "chain length")
	total := 2*n + 5
	names := rapid.SliceOfNDistinct(ceNameGen, total, total, func(s string) string { return s }).Draw(rt, "names")
	lay := &ceLayout{
		n: n, chain: names[:n], fname: names[n], absent: names[n+1], extra: names[n+2 : n+4],
		data: map[string][]byte{}, project: fx.Project, session: fx.Session,
	}
	linkNames := names[n+4:]
	for level := 1; level <= n; level++ {
		addDir(rt, fx.Project, lay.parent(level), 0o755)
	}
	for level := 0; level <= n; level++ {
		minLen := 0
		if level == 0 || level == n {
			minLen = 1 // the two files that the controls save: their size is visible in Remaining
		}
		data := rapid.SliceOfN(rapid.Byte(), minLen, 24).Draw(rt, "file bytes")
		rel := lay.at(level, lay.fname)
		addFile(rt, fx.Project, rel, data, 0o644)
		lay.data[rel] = data

		kind := ceLinkKind(rapid.IntRange(0, int(ceLinkKindCount)-1).Draw(rt, "link kind"))
		addSymlink(rt, fx.Project, lay.at(level, linkNames[level]), lay.linkTarget(kind, level))
		lay.links = append(lay.links, ceLink{name: linkNames[level], kind: kind})
	}
	return lay
}

// cePath is one hostile path with what the coverage counters need to know about it.
type cePath struct {
	class   ceClass
	path    string
	level   int        // the level the path was built at
	hasLink bool       // class ceMiddleLink: the path goes through links[level]
	kind    ceLinkKind // the kind of that link
	deep    bool       // the walk opens three or more real directories before the link
}

// ceDrawPath draws a path of the given class. deepest puts a ceMiddleLink at the deepest level.
func ceDrawPath(rt *rapid.T, lay *ceLayout, class ceClass, deepest bool) cePath {
	rt.Helper()
	level := rapid.IntRange(0, lay.n).Draw(rt, "level")
	if deepest {
		level = lay.n
	}
	pool := lay.pool()
	pick := func(label string) string { return rapid.SampledFrom(pool).Draw(rt, label) }
	tail := func(label string) string {
		return strings.Join(rapid.SliceOfN(rapid.SampledFrom(pool), 1, 3).Draw(rt, label), "/")
	}
	hostile := []string{"..", ".", "", "x\x00y"}
	p := cePath{class: class, level: level}

	switch class {
	case ceMiddleLink:
		l := lay.links[level]
		p.path = lay.at(level, l.name) + "/" + tail("tail below the link")
		p.hasLink, p.kind, p.deep = true, l.kind, level >= 3

	case ceDotDot:
		switch rapid.IntRange(0, 3).Draw(rt, "dot-dot form") {
		case 0: // ../x
			p.path = strings.Repeat("../", rapid.IntRange(1, 3).Draw(rt, "ups")) + pick("name")
		case 1: // a/../../x, a/..
			comps := slices.Clone(lay.chain[:level])
			for i, ups := 0, rapid.IntRange(1, level+2).Draw(rt, "ups"); i < ups; i++ {
				comps = append(comps, "..")
			}
			if rapid.Bool().Draw(rt, "a name after the dots") {
				comps = append(comps, pick("name"))
			}
			p.path = strings.Join(comps, "/")
		case 2: // the Session_Dir by a relative path
			p.path = "../" + filepath.Base(lay.session) + "/undo.jsonl"
		default:
			p.path = ".."
		}

	case ceAbsolute:
		switch rapid.IntRange(0, 5).Draw(rt, "absolute form") {
		case 0:
			p.path = "/etc/passwd"
		case 1:
			p.path = "/"
		case 2:
			p.path = "/" + pick("name")
		case 3: // the absolute host path of a real file inside the project
			p.path = lay.project + "/" + lay.at(lay.n, lay.fname)
		case 4:
			p.path = lay.session + "/undo.jsonl"
		default:
			p.path = "//" + pick("name")
		}

	case ceNul:
		file := lay.at(level, lay.fname)
		switch rapid.IntRange(0, 4).Draw(rt, "NUL form") {
		case 0:
			p.path = "\x00"
		case 1:
			p.path = pick("name") + "\x00"
		case 2: // the name of a real file, then a NUL: a C string would end here
			p.path = file + "\x00"
		case 3:
			p.path = file + "\x00/" + tail("tail after the NUL")
		default:
			p.path = lay.at(level, lay.links[level].name) + "/" + pick("name") + "\x00" + pick("name")
		}

	case ceDot:
		switch rapid.IntRange(0, 4).Draw(rt, "dot form") {
		case 0:
			p.path = "."
		case 1:
			p.path = "./" + pick("name")
		case 2:
			p.path = lay.at(level, ".")
		case 3:
			p.path = lay.at(level, ".") + "/" + pick("name")
		default:
			p.path = pick("name") + "/."
		}

	case ceEmpty:
		p.path = ""

	case ceEmptyComp:
		comps := rapid.SliceOfN(rapid.SampledFrom(pool), 1, 3).Draw(rt, "names")
		pos := rapid.IntRange(1, len(comps)).Draw(rt, "position of the empty component")
		p.path = strings.Join(slices.Insert(comps, pos, ""), "/")

	case ceCombo:
		var comps []string
		switch rapid.IntRange(0, 2).Draw(rt, "combination form") {
		case 0: // random components with one defect forced in
			bag := append(slices.Clone(pool), lay.linkNames()...)
			k := rapid.IntRange(2, 6).Draw(rt, "components")
			comps = rapid.SliceOfN(rapid.SampledFrom(bag), k, k).Draw(rt, "components")
			comps[rapid.IntRange(0, k-1).Draw(rt, "defect at")] = rapid.SampledFrom(hostile).Draw(rt, "defect")
		case 1: // a symlink in a middle component, then a defect
			comps = append(slices.Clone(lay.chain[:level]), lay.links[level].name, rapid.SampledFrom(hostile).Draw(rt, "defect"), pick("name"))
		default: // a defect, then a symlink
			comps = []string{rapid.SampledFrom(hostile).Draw(rt, "defect"), lay.links[level].name, pick("name")}
		}
		p.path = strings.Join(comps, "/")

	case ceNotDir:
		p.path = lay.at(level, lay.fname) + "/" + tail("tail below the file")

	default: // ceAbsentEntry
		switch rapid.IntRange(0, 2).Draw(rt, "absent form") {
		case 0:
			p.path = lay.at(level, lay.absent)
		case 1:
			p.path = lay.absent + "/" + tail("tail below the missing entry")
		default:
			p.path = lay.at(level, lay.absent) + "/" + tail("tail below the missing entry")
		}
	}
	return p
}

// ceObs is what one observation of the world holds. Two observations are equal when no call between them changed
// anything the Journal owns or the project.
type ceObs struct {
	tree    treeSnapshot
	sess    sessionSnapshot
	rem     int64
	limited bool
	state   map[string]entryState
	writes  int // Write calls on the undo descriptor
	syncs   int // Sync calls on the undo descriptor
	nextPre uint64
	failed  error // the failure latch
}

func ceObserve(rt *rapid.T, fx *journalFixture, budget *quota.Budget) ceObs {
	rt.Helper()
	o := ceObs{
		tree:   snapshotTree(rt, fx.Project),
		sess:   snapshotSession(rt, fx.Session),
		state:  dumpState(fx.J),
		writes: fx.Undo.Writes(),
		syncs:  fx.Undo.Syncs(),
	}
	o.rem, o.limited = budget.Remaining()
	fx.J.mu.Lock()
	o.nextPre, o.failed = fx.J.nextPre, fx.J.failed
	fx.J.mu.Unlock()
	return o
}

// ceRequireSame fails the check unless after equals before. line is the one line that the call may have appended to
// undo.jsonl with a single Write and no fsync; nil means that nothing may have changed. A refusal must not latch.
func ceRequireSame(rt *rapid.T, desc string, before, after ceObs, line []byte) {
	rt.Helper()
	wantSess, wantWrites := before.sess, before.writes
	if line != nil {
		wantSess.Undo += string(line)
		wantWrites++
	}
	requireEqualSnapshots(rt, desc+": the project tree", before.tree, after.tree)
	requireEqualSnapshots(rt, desc+": the Session_Dir (undo.jsonl and pre/)", wantSess, after.sess)
	if after.rem != before.rem || after.limited != before.limited {
		rt.Fatalf("%s: Remaining %d -> %d: a refused call took bytes from the budget", desc, before.rem, after.rem)
	}
	if !maps.Equal(before.state, after.state) {
		rt.Fatalf("%s: the state trie changed from %v to %v", desc, before.state, after.state)
	}
	if after.writes != wantWrites || after.syncs != before.syncs {
		rt.Fatalf("%s: undo descriptor Write calls %d -> %d (want %d), Sync calls %d -> %d (want %d)",
			desc, before.writes, after.writes, wantWrites, before.syncs, after.syncs, before.syncs)
	}
	if after.nextPre != before.nextPre {
		rt.Fatalf("%s: the next Pre_Image number moved %d -> %d: a Pre_Image was started", desc, before.nextPre, after.nextPre)
	}
	if after.failed != nil {
		rt.Fatalf("%s: the Journal latched: %v", desc, after.failed)
	}
}

// ceCapfsError asks capfs what it says about path, with the Root method that the hooks call first. Stat accepts the
// empty path as the root itself, so for "" the answer comes from Readlink, which wants a name. Neither call changes
// anything.
func ceCapfsError(root *capfs.Root, path string) error {
	if path == "" {
		_, err := root.Readlink(path)
		return err
	}
	_, err := root.Stat(path)
	return err
}

// ceReaches reports whether target is in the chain of err: err itself, or anything reached through Unwrap() error or
// Unwrap() []error. It compares values and does not use Is methods, so it sees only what the wrapping kept.
func ceReaches(err, target error) bool {
	if err == nil {
		return false
	}
	if reflect.TypeOf(err).Comparable() && err == target {
		return true
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		return ceReaches(u.Unwrap(), target)
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			if ceReaches(e, target) {
				return true
			}
		}
	}
	return false
}

// ceCall makes one hook call with the hostile path p.
func ceCall(j *Journal, lay *ceLayout, h ceHook, p string) error {
	switch h {
	case ceModify:
		return j.BeforeModify(p)
	case ceRemove:
		return j.BeforeRemove(p)
	case ceRenameDst:
		return j.BeforeRename(lay.fname, p)
	case ceRenameSrc:
		return j.BeforeRename(p, lay.absent)
	case ceCreated:
		return j.Created(p)
	case ceRenamedSrc:
		return j.Renamed(p, lay.fname)
	case ceRenamedDst:
		return j.Renamed(lay.fname, p)
	default:
		panic(fmt.Sprintf("ceCall: unknown hook %d", int(h)))
	}
}

// ceDescribe names a call for a failure message.
func ceDescribe(h ceHook, p string, lay *ceLayout) string {
	switch h {
	case ceModify:
		return fmt.Sprintf("BeforeModify(%q)", p)
	case ceRemove:
		return fmt.Sprintf("BeforeRemove(%q)", p)
	case ceRenameDst:
		return fmt.Sprintf("BeforeRename(%q, %q)", lay.fname, p)
	case ceRenameSrc:
		return fmt.Sprintf("BeforeRename(%q, %q)", p, lay.absent)
	case ceCreated:
		return fmt.Sprintf("Created(%q)", p)
	case ceRenamedSrc:
		return fmt.Sprintf("Renamed(%q, %q)", p, lay.fname)
	case ceRenamedDst:
		return fmt.Sprintf("Renamed(%q, %q)", lay.fname, p)
	default:
		return fmt.Sprintf("hook %d(%q)", int(h), p)
	}
}

// ceEffective returns the path that the hook hands to capfs. BeforeRename ignores src, so for ceRenameSrc it is the
// good dst. Renamed hands nothing to capfs, and gives ok false.
func ceEffective(h ceHook, p string, lay *ceLayout) (path string, ok bool) {
	switch h {
	case ceModify, ceRemove, ceRenameDst, ceCreated:
		return p, true
	case ceRenameSrc:
		return lay.absent, true
	default:
		return "", false
	}
}

// ceCoverage counts, across the run, what the property depends on. require fails the test when one count is zero.
type ceCoverage struct {
	checks    atomic.Int64
	hookCalls [ceHookCount]atomic.Int64 // calls of each hook with a hostile path
	wantErr   [ceHookCount]atomic.Int64 // calls that had to fail with the capfs error
	wantNil   [ceHookCount]atomic.Int64 // calls that had to return nil (a missing entry, or an ignored src)
	classes   [ceClassCount]atomic.Int64
	linkKinds [ceLinkKindCount]atomic.Int64 // middle-link paths through each kind of link
	outside   atomic.Int64                  // middle-link paths whose link points outside the root
	deep      atomic.Int64                  // middle-link paths that walk three or more real directories first

	derivedSymlink atomic.Int64 // capfs gave ErrSymlink for a middle-link path
	derivedEscapes atomic.Int64 // capfs gave ErrEscapes for a dot-dot or absolute path
	derivedInvalid atomic.Int64 // capfs gave ErrInvalidPath for a NUL, dot, empty or empty-component path
	derivedNotDir  atomic.Int64 // capfs gave ENOTDIR and no sentinel
	derivedMissing atomic.Int64 // capfs gave ENOENT

	renamedNil atomic.Int64 // Renamed returned nil and appended one line
	renamedErr atomic.Int64 // Renamed returned an encode error and appended nothing
	controls   atomic.Int64 // control calls that succeeded
}

func (c *ceCoverage) notePath(p cePath) {
	c.classes[p.class].Add(1)
	if p.hasLink {
		c.linkKinds[p.kind].Add(1)
		if p.kind.outside() {
			c.outside.Add(1)
		}
	}
	if p.deep {
		c.deep.Add(1)
	}
}

// noteDerived records which sentinel capfs gave for the class of the path.
func (c *ceCoverage) noteDerived(class ceClass, cerr error) {
	var en syscall.Errno
	switch {
	case class == ceMiddleLink && errors.Is(cerr, capfs.ErrSymlink):
		c.derivedSymlink.Add(1)
	case (class == ceDotDot || class == ceAbsolute) && errors.Is(cerr, capfs.ErrEscapes):
		c.derivedEscapes.Add(1)
	case (class == ceNul || class == ceDot || class == ceEmpty || class == ceEmptyComp) && errors.Is(cerr, capfs.ErrInvalidPath):
		c.derivedInvalid.Add(1)
	case class == ceNotDir && errors.As(cerr, &en) && en == syscall.ENOTDIR && !errors.Is(cerr, capfs.ErrSymlink):
		c.derivedNotDir.Add(1)
	case class == ceAbsentEntry && errors.Is(cerr, fs.ErrNotExist):
		c.derivedMissing.Add(1)
	}
}

func (c *ceCoverage) require(t *testing.T) {
	t.Helper()
	miss := func(what string, n int64) {
		if n == 0 {
			t.Errorf("the run never reached the case %q", what)
		}
	}
	for h := ceHook(0); h < ceHookCount; h++ {
		miss("a hostile path through "+ceHookNames[h], c.hookCalls[h].Load())
	}
	for _, h := range []ceHook{ceModify, ceRemove, ceRenameDst, ceCreated} {
		miss(ceHookNames[h]+" refused with the capfs error", c.wantErr[h].Load())
	}
	for _, h := range []ceHook{ceRemove, ceRenameDst, ceRenameSrc} {
		miss(ceHookNames[h]+" returning nil (a missing entry or an ignored src)", c.wantNil[h].Load())
	}
	for k := ceClass(0); k < ceClassCount; k++ {
		miss("a path with "+ceClassNames[k], c.classes[k].Load())
	}
	for k := ceLinkKind(0); k < ceLinkKindCount; k++ {
		miss("a middle-link path through "+ceLinkKindNames[k], c.linkKinds[k].Load())
	}
	miss("a middle-link path through a symlink that points outside the root", c.outside.Load())
	miss("a path that walks three or more real directories before it fails", c.deep.Load())
	miss("capfs gave ErrSymlink for a middle-link path", c.derivedSymlink.Load())
	miss("capfs gave ErrEscapes for a dot-dot or absolute path", c.derivedEscapes.Load())
	miss("capfs gave ErrInvalidPath for a NUL, dot, empty or empty-component path", c.derivedInvalid.Load())
	miss("capfs gave ENOTDIR and no sentinel", c.derivedNotDir.Load())
	miss("capfs gave ENOENT", c.derivedMissing.Load())
	miss("Renamed returned nil and appended one line", c.renamedNil.Load())
	miss("Renamed returned an encode error", c.renamedErr.Load())
	miss("a control call that succeeded", c.controls.Load())
}

// ceRequireWraps fails the check unless err is the Journal's wrapping of cerr, the error that capfs gave for path.
func ceRequireWraps(rt *rapid.T, desc, op string, err, cerr error, path string) {
	rt.Helper()
	if err == nil {
		rt.Fatalf("%s = nil, want an error: capfs refuses %q with %v", desc, path, cerr)
	}
	for _, s := range ceCapfsSentinels {
		want := errors.Is(cerr, s.err)
		if got := errors.Is(err, s.err); got != want {
			rt.Fatalf("%s = %v: errors.Is(err, %s) = %v, want %v, as for the capfs error %v", desc, err, s.name, got, want, cerr)
		}
		if !want {
			continue
		}
		if !ceReaches(err, s.err) {
			rt.Fatalf("%s = %v: the unwrap chain of the error does not contain %s", desc, err, s.name)
		}
		if !strings.Contains(err.Error(), s.err.Error()) {
			rt.Fatalf("%s = %q: the text drops the cause %q", desc, err, s.err)
		}
	}
	var en syscall.Errno
	if errors.As(cerr, &en) && !errors.Is(err, en) {
		rt.Fatalf("%s = %v: the operating-system error %v of the capfs error is not in the chain", desc, err, en)
	}
	if got, want := errors.Is(err, fs.ErrNotExist), errors.Is(cerr, fs.ErrNotExist); got != want {
		rt.Fatalf("%s = %v: errors.Is(err, fs.ErrNotExist) = %v, want %v, as for the capfs error %v", desc, err, got, want, cerr)
	}
	if !strings.Contains(err.Error(), op) {
		rt.Fatalf("%s = %q: the text does not name the hook (%q)", desc, err, op)
	}
	if path != "" && !strings.Contains(err.Error(), cerr.Error()) {
		rt.Fatalf("%s = %q: the text does not hold the capfs message %q", desc, err, cerr)
	}
}

// ceCheckCall makes one hook call with the hostile path p, checks the result, and returns the observation after it.
func ceCheckCall(rt *rapid.T, fx *journalFixture, budget *quota.Budget, lay *ceLayout, cov *ceCoverage, before ceObs, h ceHook, p cePath) (after ceObs, appended bool) {
	rt.Helper()
	desc := ceDescribe(h, p.path, lay)
	op := ceOpNames[h]
	cov.hookCalls[h].Add(1)

	eff, hasEff := ceEffective(h, p.path, lay)
	var cerr error
	if hasEff {
		cerr = ceCapfsError(fx.Root, eff)
		if cerr == nil {
			rt.Fatalf("%s: capfs accepts %q: the generator must make paths that capfs refuses or that name nothing", desc, eff)
		}
		if eff == p.path {
			cov.noteDerived(p.class, cerr)
		}
	}

	err := ceCall(fx.J, lay, h, p.path)
	after = ceObserve(rt, fx, budget)

	if !hasEff {
		return after, ceCheckRenamed(rt, desc, h, err, before, after, p, lay, cov)
	}

	if missing := errors.Is(cerr, fs.ErrNotExist); missing && ceRemoveLike(h) {
		// A missing entry is not an error for BeforeRemove, and so for BeforeRename's target: Requirement 16
		// criterion 6 does not apply, because capfs refused nothing and the Journal returned no error.
		cov.wantNil[h].Add(1)
		if err != nil {
			rt.Fatalf("%s = %v, want nil: capfs says %v, a missing entry", desc, err, cerr)
		}
	} else {
		cov.wantErr[h].Add(1)
		ceRequireWraps(rt, desc, op, err, cerr, eff)
	}
	ceRequireSame(rt, desc, before, after, nil)
	return after, false
}

// ceCheckRenamed checks a Renamed call with a hostile path. Renamed makes no capfs call, so no capfs sentinel can come
// out of it. It returns nil exactly when the record encodes, and appends then one line with one Write and no fsync;
// otherwise it returns an encode error and appends nothing.
func ceCheckRenamed(rt *rapid.T, desc string, h ceHook, err error, before, after ceObs, p cePath, lay *ceLayout, cov *ceCoverage) (appended bool) {
	rt.Helper()
	for _, s := range ceCapfsSentinels {
		if errors.Is(err, s.err) {
			rt.Fatalf("%s = %v: errors.Is(err, %s) is true, but Renamed makes no capfs call", desc, err, s.name)
		}
	}
	src, dst := lay.fname, p.path
	if h == ceRenamedSrc {
		src, dst = p.path, lay.fname
	}
	line, encErr := encodeUndo(undoRecord{Kind: undoKindRename, From: src, To: dst})
	if encErr != nil {
		if !errors.Is(err, errUndoEncode) {
			rt.Fatalf("%s = %v, want an encode error: the record does not encode (%v)", desc, err, encErr)
		}
		ceRequireSame(rt, desc, before, after, nil)
		cov.renamedErr.Add(1)
		return false
	}
	if err != nil {
		rt.Fatalf("%s = %v, want nil: the record encodes", desc, err)
	}
	ceRequireSame(rt, desc, before, after, line)
	cov.renamedNil.Add(1)
	return true
}

// ceRequireLine fails the check unless the undo log gained exactly the line that encodes want.
func ceRequireLine(rt *rapid.T, desc string, before, after sessionSnapshot, want undoRecord) {
	rt.Helper()
	line, err := encodeUndo(want)
	if err != nil {
		rt.Fatalf("%s: the expected record %+v does not encode: %v", desc, want, err)
	}
	if !strings.HasPrefix(after.Undo, before.Undo) || after.Undo[len(before.Undo):] != string(line) {
		rt.Fatalf("%s: undo.jsonl gained %q, want exactly %q", desc, strings.TrimPrefix(after.Undo, before.Undo), line)
	}
}

// ceRequireSaved checks a control save of the real file rel: one Pre_Image of its bytes, one durable record of kind, the
// budget down by the size, and the state that the hook leaves.
func ceRequireSaved(rt *rapid.T, desc string, lay *ceLayout, before, after ceObs, rel, kind string, wantState entryState) {
	rt.Helper()
	size, mode, num := uint64(len(lay.data[rel])), uint32(0o644), before.nextPre
	ceRequireLine(rt, desc, before.sess, after.sess, undoRecord{Kind: kind, Path: rel, Type: undoTypeFile, Mode: &mode, Size: &size, Pre: &num})

	pre, ok := after.sess.Pre[preName(num)]
	if !ok || pre.Kind != kindFile || pre.Size != int64(size) || len(after.sess.Pre) != len(before.sess.Pre)+1 {
		rt.Fatalf("%s: pre/ holds %d files (was %d) and pre/%s is %v (present %v), want one new file of %d bytes",
			desc, len(after.sess.Pre), len(before.sess.Pre), preName(num), pre, ok, size)
	}
	want := before
	want.sess = after.sess
	want.rem -= int64(size)
	want.nextPre = num + 1
	want.writes++
	want.syncs++
	want.state = maps.Clone(before.state)
	if wantState == stateNone {
		delete(want.state, rel)
	} else {
		want.state[rel] = wantState
	}
	if !maps.Equal(want.state, after.state) || after.rem != want.rem || after.limited != want.limited ||
		after.nextPre != want.nextPre || after.writes != want.writes || after.syncs != want.syncs || after.failed != nil {
		rt.Fatalf("%s: observed state %v, Remaining %d, next Pre_Image %d, Write calls %d, Sync calls %d, latch %v; want state %v, Remaining %d, next Pre_Image %d, Write calls %d, Sync calls %d, no latch",
			desc, after.state, after.rem, after.nextPre, after.writes, after.syncs, after.failed,
			want.state, want.rem, want.nextPre, want.writes, want.syncs)
	}
	requireEqualSnapshots(rt, desc+": the project tree", before.tree, after.tree)
}

// ceControls makes four calls with good paths after the hostile ones. They must succeed and record what they should,
// which shows that no refusal latched the Journal or left state behind, and that the hostile calls above were refused
// for their paths and not for some other reason.
func ceControls(rt *rapid.T, fx *journalFixture, budget *quota.Budget, lay *ceLayout, cov *ceCoverage, cur ceObs) (records int) {
	rt.Helper()
	deep := lay.at(lay.n, lay.fname)
	root := lay.fname
	dir := lay.parent(lay.n)

	desc := fmt.Sprintf("control BeforeModify(%q)", deep)
	if err := fx.J.BeforeModify(deep); err != nil {
		rt.Fatalf("%s = %v, want nil: a refused call latched the Journal or left state behind", desc, err)
	}
	after := ceObserve(rt, fx, budget)
	ceRequireSaved(rt, desc, lay, cur, after, deep, undoKindModify, stateSaved)
	cur = after
	cov.controls.Add(1)

	desc = fmt.Sprintf("control BeforeRemove(%q), an absent path", lay.absent)
	if err := fx.J.BeforeRemove(lay.absent); err != nil {
		rt.Fatalf("%s = %v, want nil: a missing entry is not an error", desc, err)
	}
	after = ceObserve(rt, fx, budget)
	ceRequireSame(rt, desc, cur, after, nil)
	cur = after
	cov.controls.Add(1)

	desc = fmt.Sprintf("control BeforeRename(%q, %q)", deep, root)
	if err := fx.J.BeforeRename(deep, root); err != nil {
		rt.Fatalf("%s = %v, want nil", desc, err)
	}
	after = ceObserve(rt, fx, budget)
	ceRequireSaved(rt, desc, lay, cur, after, root, undoKindRemove, stateNone)
	cur = after
	cov.controls.Add(1)

	desc = fmt.Sprintf("control Created(%q)", dir)
	if err := fx.J.Created(dir); err != nil {
		rt.Fatalf("%s = %v, want nil", desc, err)
	}
	after = ceObserve(rt, fx, budget)
	line, err := encodeUndo(undoRecord{Kind: undoKindCreate, Path: dir, Type: undoTypeDir})
	if err != nil {
		rt.Fatalf("%s: the expected record does not encode: %v", desc, err)
	}
	want := cur // Created appends one lazy line, sets the state of dir to created, and changes nothing else
	want.state = maps.Clone(cur.state)
	want.state[dir] = stateCreated
	ceRequireSame(rt, desc, want, after, line)
	cov.controls.Add(1)
	return 3
}

// Feature: quota-audit-journal, Property 27: Capfs sentinels survive the Journal's wrapping
//
// **Validates: Requirements 16.6**
func TestProp27CapfsSentinelsSurviveWrapping(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var cov ceCoverage

	rapid.Check(t, func(rt *rapid.T) {
		ceCheck(rt, outer, &cov)
	})
	if t.Failed() {
		return
	}
	t.Logf("checks %d; Renamed returned nil %d times and an encode error %d times", cov.checks.Load(), cov.renamedNil.Load(), cov.renamedErr.Load())
	cov.require(t)
}

// ceCheck is one check: a fresh Journal over a generated project, the hostile paths sent through every hook, and the
// controls.
func ceCheck(rt *rapid.T, outer string, cov *ceCoverage) {
	budget := quota.New(ceBudget)
	fx := newJournalIn(rt, freshDir(rt, outer), journalOpts{budget: budget, noUndoSync: true})
	lay := ceBuildLayout(rt, fx)
	cov.checks.Add(1)

	// The first path always goes through a symlink at the deepest level, so every check walks deep before it fails.
	paths := []cePath{ceDrawPath(rt, lay, ceMiddleLink, true)}
	for i, extra := 0, rapid.IntRange(1, 4).Draw(rt, "more paths"); i < extra; i++ {
		class := ceClass(rapid.IntRange(0, int(ceClassCount)-1).Draw(rt, "class"))
		paths = append(paths, ceDrawPath(rt, lay, class, false))
	}

	cur := ceObserve(rt, fx, budget)
	records := 0
	for _, p := range paths {
		cov.notePath(p)
		for _, h := range rapid.Permutation(ceAllHooks).Draw(rt, "hook order") {
			var appended bool
			cur, appended = ceCheckCall(rt, fx, budget, lay, cov, cur, h, p)
			if appended {
				records++
			}
		}
	}
	records += ceControls(rt, fx, budget, lay, cov, cur)

	// The log is whole: one line for each record that a call appended, every line strictly decodable.
	if got := len(readUndo(rt, fx.J)); got != records {
		rt.Fatalf("undo.jsonl holds %d records, want %d", got, records)
	}
}
