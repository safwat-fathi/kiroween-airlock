//go:build darwin

package journal

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
	"pgregory.net/rapid"
)

// Property 18 checks that no byte of a Pre_Image name comes from a guest-chosen path. A check builds 1 to 20 distinct
// regular files under hostile but root-contained names, saves each through BeforeModify, and then lists pre/. The
// listing must be exactly preName(1) .. preName(k), nothing else, whatever the names were. A second branch calls
// BeforeRemove on the same files in a drawn order, which saves each file again under a new number, and the same rule
// must hold with the numbering continuing at k+1.
//
// The names, all valid UTF-8, none containing NUL or '/', and none equal to "." or "..":
//
//	majority   lower-case ASCII, because APFS is case-insensitive
//	long       up to 200 bytes of ASCII and of 3 and 4 byte runes (NAME_MAX is 255 on APFS)
//	unicode    accented letters, combining marks, and an NFC form next to its NFD form
//	hostile    spaces, a leading '-', '\n', '\r', quotes, backslashes, '%06d', escape sequences, "a..b", dotfiles
//	pre-like   "000001", "pre", "undo.jsonl" and other names that look like the journal's own files
//
// Two paths that APFS would treat as one file (a case or NFC/NFD variant, or a file used as a directory) are never both
// created: pnTree de-duplicates by a folded key, and Lstat on the real tree is a second check, so a collision skips a
// candidate and never overwrites a file.
//
// pnCoverage counts, over the files that were saved, how many reached each class of names, and the test fails when a
// count is zero, so a generator that stops producing a class cannot make the property pass without it. Every helper
// here starts with "pn".

// Limits of the generated names and paths.
const (
	pnMaxFiles  = 20  // files in one check
	pnMaxDepth  = 4   // components in one path
	pnMaxComp   = 200 // bytes in one component (NAME_MAX is 255)
	pnMaxRel    = 640 // bytes in one relative path (PATH_MAX is 1024, and the project path is under 200)
	pnLongBytes = 100 // a component of at least this many bytes counts as long
)

var (
	pnLower = []rune("abcdefghijklmnopqrstuvwxyz0123456789")

	// pnWide holds runes of 3 or 4 bytes, so 34 to 48 of them make a name of 102 to 192 bytes.
	pnWide = []rune("日本語한국어😀🙂🔒∑∂")

	// pnBases are the letters that a combining piece is built on; pnMarks are the combining marks put after one.
	pnBases = []rune("eanuoéñüåжπΩ")
	pnMarks = []rune{0x0300, 0x0301, 0x0308, 0x0323, 0x0327}

	// pnPairs are letters in their NFC form and the NFD form of the same letter.
	pnPairs = [][2]string{
		{"\u00e9", "e\u0301"}, {"\u00f1", "n\u0303"}, {"\u00fc", "u\u0308"}, {"\u00e5", "a\u030a"}, {"\u1ec7", "e\u0323\u0302"},
	}
	pnStems = []string{"", "caf", "a", "x", "n"}

	pnLeads = []string{"-", "--", "-rf", " ", "  ", "-\n"}

	pnDotNames = []string{"a..b", "..a", "a..", "...", "....", ".hidden", ".git", ".env", ".airlock", ".a.", "a.b.c", "..x.."}

	// pnTokens are glued together, one to five at a time, into a hostile name.
	pnTokens = []string{
		"a", "b", "x1", "foo",
		" ", "  ", "a b",
		"-", "--", "-rf",
		"\n", "\r", "\t", "a\nb",
		"\"", "'", "`", "\\", "\\n", "$", "$(id)", "%s", "%d", "%06d", "${x}",
		"*", "?", "[", "]", ";", "|", "&", "<", ">", "(", ")", "{", "}", "~", "#", ":", "=", ",", "!", "^", "@",
		"..", ".", "...", ".hidden",
		"\x1b[2J", "\x7f", "\x01",
		"é", "e\u0301", "日", "😀",
		"000001", "pre",
	}

	// pnDirPool holds names that several files share as directories, so paths meet in the same directory and a file
	// can sit where another path needs a directory.
	pnDirPool = []string{"d", "sub", "-d", "d d", "é", "x\ny", "dir..", "pre", "000001"}

	pnModes = []os.FileMode{0o600, 0o644, 0o640, 0o444, 0o400, 0o755, 0o700}

	// pnPreLike are names that look like the journal's own files: every Pre_Image number a check can reach, and
	// near misses.
	pnPreLike = func() []string {
		out := []string{"0000001", "1", "00000", "999999", "1234567", "pre", "undo.jsonl", "rolled-back.jsonl", "diff-1"}
		for i := 1; i <= 25; i++ {
			out = append(out, preName(uint64(i)))
		}
		return out
	}()
)

// pnComponent draws one path component. dir is true for a component that is not the last, which is sometimes taken
// from the shared pool.
func pnComponent(t *rapid.T, label string, dir bool) string {
	if dir && rapid.IntRange(0, 2).Draw(t, label+"-pool") == 0 {
		return rapid.SampledFrom(pnDirPool).Draw(t, label)
	}
	var s string
	switch style := rapid.IntRange(0, 15).Draw(t, label+"-style"); style {
	case 0, 1, 2, 3, 4, 5, 6:
		s = rapid.StringOfN(rapid.SampledFrom(pnLower), 1, 10, -1).Draw(t, label)
	case 7: // a leading '-' or space
		s = rapid.SampledFrom(pnLeads).Draw(t, label+"-lead") +
			rapid.StringOfN(rapid.SampledFrom(pnLower), 0, 8, -1).Draw(t, label)
	case 8: // long ASCII, 100 to 196 bytes
		s = rapid.SampledFrom([]string{"", "-", " ", "\n", "000001"}).Draw(t, label+"-prefix") +
			rapid.StringOfN(rapid.SampledFrom(pnLower), pnLongBytes, 190, -1).Draw(t, label)
	case 9: // long, 102 to 192 bytes of 3 and 4 byte runes
		s = rapid.StringOfN(rapid.SampledFrom(pnWide), 34, 48, -1).Draw(t, label)
	case 10: // letters with combining marks
		for i, n := 0, rapid.IntRange(1, 6).Draw(t, label+"-pieces"); i < n; i++ {
			s += string(rapid.SampledFrom(pnBases).Draw(t, label+"-base"))
			for _, m := range rapid.SliceOfN(rapid.SampledFrom(pnMarks), 0, 2).Draw(t, label+"-marks") {
				s += string(m)
			}
		}
	case 11: // a letter in its NFC or its NFD form, so two names can be one file on APFS
		pair := rapid.SampledFrom(pnPairs).Draw(t, label+"-pair")
		form := 0
		if rapid.Bool().Draw(t, label+"-nfd") {
			form = 1
		}
		s = rapid.SampledFrom(pnStems).Draw(t, label+"-stem") + pair[form]
	case 12:
		s = rapid.SampledFrom(pnPreLike).Draw(t, label)
	case 13:
		s = rapid.SampledFrom(pnDotNames).Draw(t, label)
	default:
		s = strings.Join(rapid.SliceOfN(rapid.SampledFrom(pnTokens), 1, 5).Draw(t, label), "")
	}
	return pnFixName(s)
}

// pnFixName makes s a legal name: at most pnMaxComp bytes, cut at a rune boundary, and not empty, "." or "..".
func pnFixName(s string) string {
	s = pnCut(s, pnMaxComp)
	if s == "" || s == "." || s == ".." {
		s += "x"
	}
	return s
}

// pnCut returns the longest prefix of s that has at most n bytes and ends at a rune boundary.
func pnCut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// pnClamp halves the longest component until the relative path has at most pnMaxRel bytes, so that the host path of a
// file stays below PATH_MAX. Four components of 200 bytes are the only case that needs it.
func pnClamp(comps []string) {
	for guard := 0; guard < 64; guard++ {
		total, longest := len(comps)-1, 0
		for i, c := range comps {
			total += len(c)
			if len(c) > len(comps[longest]) {
				longest = i
			}
		}
		if total <= pnMaxRel || len(comps[longest]) <= 1 {
			return
		}
		comps[longest] = pnFixName(pnCut(comps[longest], len(comps[longest])/2))
	}
}

// pnFold is the key under which APFS would see two names as one: NFD, then case folding, then NFD again. It over-folds
// where Go's tables differ from APFS's, which only costs a candidate.
func pnFold(name string) string {
	return norm.NFD.String(cases.Fold().String(norm.NFD.String(name)))
}

// pnTree remembers the folded path of every file and directory a check has made.
type pnTree struct{ files, dirs map[string]bool }

func newPnTree() *pnTree { return &pnTree{files: map[string]bool{}, dirs: map[string]bool{}} }

// accept reports whether the file at comps can be made below project next to what the tree already holds: no folded
// prefix is a file, and the folded path is neither a file nor a directory. It then asks the real tree, which is the
// authority on what APFS treats as one name, and records the path when both agree.
func (tr *pnTree) accept(tb rapid.TB, project string, comps []string) bool {
	tb.Helper()
	keys := make([]string, len(comps))
	key := ""
	for i, c := range comps {
		if i > 0 {
			key += "/"
		}
		key += pnFold(c)
		keys[i] = key
	}
	last := len(comps) - 1
	for _, k := range keys[:last] {
		if tr.files[k] {
			return false
		}
	}
	if tr.files[keys[last]] || tr.dirs[keys[last]] {
		return false
	}

	abs := project
	for i, c := range comps {
		abs = filepath.Join(abs, c)
		fi, err := os.Lstat(abs)
		if errors.Is(err, fs.ErrNotExist) {
			break // nothing exists here, so nothing exists below it either
		}
		if err != nil {
			tb.Fatalf("pnTree: Lstat %q: %v", abs, err)
		}
		if i == last || !fi.IsDir() {
			return false
		}
	}
	for _, k := range keys[:last] {
		tr.dirs[k] = true
	}
	tr.files[keys[last]] = true
	return true
}

// pnFile is one regular file of a check.
type pnFile struct {
	comps []string
	rel   string // the path as the journal receives it
	data  []byte
	mode  os.FileMode
}

// pnCall is one hook call of a check.
type pnCall struct {
	kind string // undoKindModify or undoKindRemove
	file *pnFile
}

// pnDrawFiles draws up to pnMaxFiles files and creates the ones the tree accepts, in project. It returns the files
// that exist, in creation order, and the number of candidates it skipped as collisions.
func pnDrawFiles(rt *rapid.T, project string) (files []*pnFile, skipped int) {
	n := rapid.IntRange(1, pnMaxFiles).Draw(rt, "files")
	same := rapid.Bool().Draw(rt, "sameContent")
	shared := rapid.SliceOfN(rapid.Byte(), 0, 48).Draw(rt, "sharedContent")
	tree := newPnTree()
	for i := 0; i < n; i++ {
		label := fmt.Sprintf("file%d", i)
		depth := rapid.IntRange(1, pnMaxDepth).Draw(rt, label+"-depth")
		comps := make([]string, depth)
		for d := range comps {
			comps[d] = pnComponent(rt, fmt.Sprintf("%s-c%d", label, d), d < depth-1)
		}
		if rapid.IntRange(0, 7).Draw(rt, label+"-own") == 0 {
			// A file named exactly like the Pre_Image that its own save will create (a skipped candidate would shift
			// the number, which is fine: it is then only a pre-looking name).
			comps = []string{preName(uint64(len(files) + 1))}
		}
		pnClamp(comps)
		data := shared
		if !same {
			data = rapid.SliceOfN(rapid.Byte(), 0, 48).Draw(rt, label+"-content")
		}
		mode := rapid.SampledFrom(pnModes).Draw(rt, label+"-mode")

		if !tree.accept(rt, project, comps) {
			skipped++
			continue
		}
		f := &pnFile{comps: comps, rel: strings.Join(comps, "/"), data: data, mode: mode}
		addFile(rt, project, f.rel, f.data, f.mode)
		files = append(files, f)
	}
	return files, skipped
}

// pnCallHook makes one hook call for f and requires that it saved f: it returns nil and appends exactly one record.
func pnCallHook(rt *rapid.T, fx *journalFixture, calls *[]pnCall, kind string, f *pnFile) {
	rt.Helper()
	before := fx.Undo.Writes()
	var err error
	switch kind {
	case undoKindModify:
		err = fx.J.BeforeModify(f.rel)
	case undoKindRemove:
		err = fx.J.BeforeRemove(f.rel)
	default:
		rt.Fatalf("pnCallHook: kind %q", kind)
	}
	if err != nil {
		rt.Fatalf("%s of %q = %v, want nil", kind, f.rel, err)
	}
	if got := fx.Undo.Writes() - before; got != 1 {
		rt.Fatalf("%s of %q appended %d undo records, want 1", kind, f.rel, got)
	}
	*calls = append(*calls, pnCall{kind: kind, file: f})
}

// pnVerify checks pre/ and the undo log after the calls in calls, which are every hook call so far in order.
//
//   - pre/ holds exactly preName(1) .. preName(len(calls)), and each name is six ASCII digits and so holds no byte of
//     any guest name that is not a digit;
//   - each is a regular file of mode 0600 whose bytes are the bytes of the file that call saved;
//   - record i has the kind of call i, the exact path the call was given, type file, the file's permission bits and
//     size, and pre number i+1: the path is recorded in the log and never in a name.
func pnVerify(rt *rapid.T, fx *journalFixture, calls []pnCall) {
	rt.Helper()
	preDir := filepath.Join(fx.Session, preDirName)
	entries, err := os.ReadDir(preDir)
	if err != nil {
		rt.Fatalf("list pre/: %v", err)
	}
	got := make([]string, len(entries))
	for i, e := range entries {
		got[i] = e.Name()
	}
	want := make([]string, len(calls))
	for i := range want {
		want[i] = preName(uint64(i + 1))
	}
	for _, name := range got {
		if len(name) != 6 || strings.Trim(name, "0123456789") != "" {
			rt.Fatalf("pre/ holds the name %q after %d saves, want six ASCII digits and nothing else; listing %q", name, len(calls), got)
		}
	}
	if !slices.Equal(got, want) {
		rt.Fatalf("pre/ holds %q after %d saves, want exactly %q", got, len(calls), want)
	}

	recs := readUndo(rt, fx.J)
	if len(recs) != len(calls) {
		rt.Fatalf("the undo log holds %d records after %d saves", len(recs), len(calls))
	}
	for i, c := range calls {
		num := uint64(i + 1)
		rec := recs[i]
		if rec.Kind != c.kind || rec.Type != undoTypeFile || rec.Path != c.file.rel {
			rt.Fatalf("record %d = kind %q type %q path %q, want kind %q type %q path %q",
				num, rec.Kind, rec.Type, rec.Path, c.kind, undoTypeFile, c.file.rel)
		}
		if rec.Pre == nil || *rec.Pre != num {
			rt.Fatalf("record %d (path %q) has pre %v, want %d", num, c.file.rel, rec.Pre, num)
		}
		if rec.Mode == nil || *rec.Mode != uint32(c.file.mode) || rec.Size == nil || *rec.Size != uint64(len(c.file.data)) {
			rt.Fatalf("record %d (path %q) has mode %v size %v, want mode %04o size %d",
				num, c.file.rel, rec.Mode, rec.Size, c.file.mode, len(c.file.data))
		}
		if rec.Target != "" || rec.From != "" || rec.To != "" {
			rt.Fatalf("record %d (path %q) carries target %q from %q to %q", num, c.file.rel, rec.Target, rec.From, rec.To)
		}

		pre := filepath.Join(preDir, preName(num))
		fi, err := os.Lstat(pre)
		if err != nil {
			rt.Fatalf("Lstat pre/%s: %v", preName(num), err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
			rt.Fatalf("pre/%s is %v, want a regular file of mode 0600", preName(num), fi.Mode())
		}
		data, err := os.ReadFile(pre)
		if err != nil {
			rt.Fatalf("read pre/%s: %v", preName(num), err)
		}
		if !bytes.Equal(data, c.file.data) {
			rt.Fatalf("pre/%s holds %q, want the %q that %q held", preName(num), data, c.file.data, c.file.rel)
		}
	}
}

// pnCoverage counts, over the saved files of a run, how many reached each class of names.
type pnCoverage struct {
	files, skipped, removeBranch                      int
	long, nonASCII, newline, leadingDash, preLooking  int
	deep, combining, space, dotdot, dotfile, quoteish int
	ownName                                           int // the file is named exactly like its own Pre_Image
}

// note counts the classes that the path rel of the i-th saved file (0-based, in creation order) reaches, each at most
// once for the file. Branch 1 saves the files in creation order, so file i gets Pre_Image number i+1.
func (c *pnCoverage) note(rel string, i int) {
	comps := strings.Split(rel, "/")
	c.files++
	if rel == preName(uint64(i+1)) {
		c.ownName++
	}
	if len(comps) >= 3 {
		c.deep++
	}
	var long, wide, nl, dash, pre, comb, sp, dd, dot, quote bool
	for _, comp := range comps {
		long = long || len(comp) >= pnLongBytes
		wide = wide || slices.ContainsFunc([]byte(comp), func(b byte) bool { return b >= 0x80 })
		nl = nl || strings.Contains(comp, "\n")
		dash = dash || strings.HasPrefix(comp, "-")
		pre = pre || comp == "pre" || comp == undoLogName || (len(comp) >= 6 && strings.Trim(comp, "0123456789") == "")
		comb = comb || strings.ContainsFunc(comp, func(r rune) bool { return r >= 0x0300 && r <= 0x036f })
		sp = sp || strings.Contains(comp, " ")
		dd = dd || strings.Contains(comp, "..")
		dot = dot || strings.HasPrefix(comp, ".")
		quote = quote || strings.ContainsAny(comp, "\"'`\\")
	}
	for _, hit := range []struct {
		yes bool
		n   *int
	}{
		{long, &c.long}, {wide, &c.nonASCII}, {nl, &c.newline}, {dash, &c.leadingDash}, {pre, &c.preLooking},
		{comb, &c.combining}, {sp, &c.space}, {dd, &c.dotdot}, {dot, &c.dotfile}, {quote, &c.quoteish},
	} {
		if hit.yes {
			*hit.n++
		}
	}
}

// require fails the test for every class that no saved file reached.
func (c *pnCoverage) require(t *testing.T) {
	t.Helper()
	t.Logf("saved files %d, skipped as collisions %d, checks with the BeforeRemove branch %d", c.files, c.skipped, c.removeBranch)
	t.Logf("names reached: long %d, non-ASCII %d, newline %d, leading dash %d, pre-looking %d, deep %d, combining %d, space %d, dotdot %d, dotfile %d, quote or backslash %d, own Pre_Image name %d",
		c.long, c.nonASCII, c.newline, c.leadingDash, c.preLooking, c.deep, c.combining, c.space, c.dotdot, c.dotfile, c.quoteish, c.ownName)
	for _, g := range []struct {
		name string
		n    int
	}{
		{"a saved file", c.files}, {"the BeforeRemove branch", c.removeBranch},
		{"a long name", c.long}, {"a non-ASCII name", c.nonASCII}, {"a name with a newline", c.newline},
		{"a name with a leading '-'", c.leadingDash}, {"a pre-looking name", c.preLooking}, {"a deep path", c.deep},
		{"a combining mark", c.combining}, {"a space", c.space}, {"'..' inside a name", c.dotdot},
		{"a dotfile", c.dotfile}, {"a quote or backslash", c.quoteish},
		{"a file named like its own Pre_Image", c.ownName},
	} {
		if g.n == 0 {
			t.Errorf("no generated case reached %s", g.name)
		}
	}
}

// **Validates: Requirements 12.4**
//
// Feature: quota-audit-journal, Property 18: Pre-image names never depend on guest-chosen text
func TestProp18PreImageNamesNeverDependOnGuestText(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var cov pnCoverage
	rapid.Check(t, func(rt *rapid.T) {
		dir := freshDir(rt, outer)
		rt.Cleanup(func() { os.RemoveAll(dir) }) // registered first, so it runs after the fixture's own cleanup
		fx := newJournalIn(rt, dir, journalOpts{noUndoSync: true})

		files, skipped := pnDrawFiles(rt, fx.Project)
		if len(files) == 0 {
			rt.Fatalf("no file was created")
		}

		// Branch 1: BeforeModify on every file, in creation order.
		var calls []pnCall
		for _, f := range files {
			pnCallHook(rt, fx, &calls, undoKindModify, f)
		}
		pnVerify(rt, fx, calls)

		// Branch 2: BeforeRemove on the same files in a drawn order. Each file was saved already, and a removal needs a
		// record of its own, so each is saved again under the next number.
		removeToo := rapid.Bool().Draw(rt, "removeToo")
		if removeToo {
			for _, f := range rapid.Permutation(files).Draw(rt, "removeOrder") {
				pnCallHook(rt, fx, &calls, undoKindRemove, f)
			}
			pnVerify(rt, fx, calls)
			cov.removeBranch++
		}

		for i, f := range files {
			cov.note(f.rel, i)
		}
		cov.skipped += skipped
	})
	cov.require(t)
}
