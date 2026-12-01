package policy

import (
	"errors"
	"strings"
	"testing"
)

// symunitPermit parses doc and fails the test if Parse rejects it.
func symunitPermit(t *testing.T, doc string) Permit {
	t.Helper()
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

// symunitPermits returns a Permit listing node_modules, vendor and café (to exercise NFC variants), one listing only
// node_modules, and one listing no package-output names.
func symunitPermits(t *testing.T) (multi, nodeOnly, none Permit) {
	t.Helper()
	multi = symunitPermit(t, `package_outputs = ["node_modules", "vendor", "café"]`)
	nodeOnly = symunitPermit(t, `package_outputs = ["node_modules"]`)
	none = symunitPermit(t, ``)
	return multi, nodeOnly, none
}

type symunitRow struct {
	name    string
	permit  Permit
	link    string
	target  string
	accept  bool
	badPath bool // the rejection must also wrap ErrBadPath (a Canonical failure)
}

// symunitTarget returns a relative target of exactly n bytes (n >= 1) made of one-byte components.
func symunitTarget(n int) string {
	s := strings.Repeat("a/", (n-1)/2) + strings.Repeat("a", 1+(n-1)%2)
	if len(s) != n {
		panic("symunitTarget: wrong length")
	}
	return s
}

func symunitRows(t *testing.T) []symunitRow {
	multi, nodeOnly, none := symunitPermits(t)
	zero := Permit{}
	return []symunitRow{
		// 11.3: no ".." component is accepted whether or not there is a package-output tree.
		{name: "plain relative target", permit: multi, link: "bin/link", target: "cli.js", accept: true},
		{name: "plain target inside tree", permit: multi, link: "node_modules/.bin/tsc", target: "typescript/bin/tsc", accept: true},
		{name: "plain target no package outputs", permit: none, link: "bin/link", target: "lib/x.js", accept: true},
		{name: "plain target zero permit", permit: zero, link: "l", target: "x", accept: true},
		{name: "hidden component target", permit: multi, link: "l", target: ".config/x", accept: true},

		// 11.1 and D-30: "." components are collapsed, not rejected.
		{name: "leading dot component", permit: none, link: "l", target: "./bin/cli.js", accept: true},
		{name: "middle dot component", permit: none, link: "l", target: "bin/./cli.js", accept: true},
		{name: "trailing dot component", permit: none, link: "l", target: "bin/.", accept: true},
		{name: "dot then dotdot in tree", permit: multi, link: "node_modules/a/l", target: "./../b", accept: true},
		{name: "dotdot then trailing dot in tree", permit: multi, link: "node_modules/a/l", target: "../b/.", accept: true},
		{name: "only dot", permit: multi, link: "l", target: "."},
		{name: "only dot dot-slash dot", permit: multi, link: "l", target: "./."},
		{name: "dot slash", permit: multi, link: "l", target: "./"},
		{name: "dot slash inside tree", permit: multi, link: "node_modules/a/l", target: "./"},

		// 11.1: other shape rejections.
		{name: "empty target", permit: multi, link: "l", target: ""},
		{name: "trailing slash", permit: multi, link: "l", target: "bin/"},
		{name: "double slash", permit: multi, link: "l", target: "a//b"},
		{name: "only slashes", permit: multi, link: "l", target: "//"},
		{name: "absolute target", permit: multi, link: "l", target: "/etc/passwd"},
		{name: "absolute target inside tree", permit: multi, link: "node_modules/a/l", target: "/node_modules/b"},
		{name: "invalid UTF-8", permit: multi, link: "l", target: "a\xffb"},
		{name: "NUL byte", permit: multi, link: "l", target: "a\x00b"},
		{name: "control rune", permit: multi, link: "l", target: "a\x07b"},
		{name: "zero-width space (Cf)", permit: multi, link: "l", target: "a\u200bb"},
		{name: "variation selector", permit: multi, link: "l", target: "a\ufe0fb"},
		{name: "case-unstable rune", permit: multi, link: "l", target: "a/\u0131", badPath: true},
		{name: "ypogegrammeni rune", permit: multi, link: "l", target: "\u1fb3", badPath: true},
		{name: "component over 255 bytes", permit: multi, link: "l", target: "a/" + strings.Repeat("b", 256), badPath: true},
		{name: "component of 255 bytes", permit: multi, link: "l", target: "a/" + strings.Repeat("b", 255), accept: true},
		{name: "target of 4095 bytes", permit: multi, link: "l", target: symunitTarget(4095), accept: true},
		{name: "target of 4096 bytes", permit: multi, link: "l", target: symunitTarget(4096)},

		// 11.2: the link path goes through Canonical.
		{name: "empty link path", permit: multi, link: "", target: "x"},
		{name: "absolute link path", permit: multi, link: "/node_modules/a/l", target: "../b", badPath: true},
		{name: "dotdot in link path", permit: multi, link: "node_modules/../l", target: "x", badPath: true},
		{name: "dot in link path", permit: multi, link: "./node_modules/a/l", target: "../b", badPath: true},
		{name: "NUL in link path", permit: multi, link: "a\x00/l", target: "x", badPath: true},
		{name: "case-unstable link path", permit: multi, link: "\u0131/l", target: "x", badPath: true},

		// 11.5: containment in the Outermost_Package_Output_Tree.
		{name: "sibling in tree", permit: multi, link: "node_modules/a/l", target: "../b", accept: true},
		{name: "tree root itself", permit: multi, link: "node_modules/a/l", target: "..", accept: true},
		{name: "tree root via dotdot then dot", permit: multi, link: "node_modules/a/l", target: "../.", accept: true},
		{name: "dotdot after descent stays in tree", permit: multi, link: "node_modules/l", target: "a/../b", accept: true},
		{name: "leaves tree into project", permit: multi, link: "node_modules/a/l", target: "../../src/x"},
		{name: "climbs above root", permit: multi, link: "node_modules/a/l", target: "../../../x"},
		{name: "resolves to project root", permit: multi, link: "node_modules/a/l", target: "../.."},
		{name: "link directly in tree to tree parent", permit: multi, link: "node_modules/l", target: ".."},
		{name: "leaves tree then returns", permit: multi, link: "node_modules/a/l", target: "../../node_modules/b", accept: true},
		{name: "vendor tree", permit: multi, link: "vendor/acme/lib/l", target: "../../other/x", accept: true},
		{name: "vendor tree escape", permit: multi, link: "vendor/acme/l", target: "../../composer.json"},
		{name: "nested tree uses outermost", permit: multi, link: "node_modules/a/node_modules/b/l", target: "../../../c", accept: true},
		{name: "nested tree escape outermost", permit: multi, link: "node_modules/a/node_modules/b/l", target: "../../../../c"},
		{name: "deep tree under project dir", permit: multi, link: "packages/app/node_modules/a/l", target: "../b", accept: true},
		{name: "deep tree escape", permit: multi, link: "packages/app/node_modules/a/l", target: "../../src"},

		// 11.4: a ".." target needs a package-output ancestor.
		{name: "no package outputs listed", permit: none, link: "node_modules/a/l", target: "../b"},
		{name: "zero permit", permit: zero, link: "node_modules/a/l", target: ".."},
		{name: "unlisted name", permit: nodeOnly, link: "vendor/a/l", target: "../b"},
		{name: "no ancestor at all", permit: multi, link: "src/a/l", target: "../b"},
		{name: "top-level link", permit: multi, link: "l", target: "../x"},
		{name: "link named node_modules is not its own tree", permit: multi, link: "node_modules", target: "../x"},
		{name: "nested link named node_modules", permit: multi, link: "src/node_modules", target: "../x"},
		{name: "link named node_modules target into itself", permit: multi, link: "src/node_modules", target: "../node_modules/x"},

		// 11.6: Canonical_Form equality, including case and NFC/NFD variants.
		{name: "case variant Node_Modules", permit: multi, link: "Node_Modules/a/l", target: "../b", accept: true},
		{name: "case variant NODE_MODULES", permit: multi, link: "NODE_MODULES/a/l", target: "../b", accept: true},
		{name: "case variant escape", permit: multi, link: "Node_Modules/a/l", target: "../../src/x"},
		{name: "case variant in target", permit: multi, link: "node_modules/a/l", target: "../../NODE_MODULES/b", accept: true},
		{name: "case variant both sides", permit: multi, link: "Node_Modules/A/l", target: "../../node_MODULES/b", accept: true},
		{name: "NFC listed name", permit: multi, link: "caf\u00e9/a/l", target: "../b", accept: true},
		{name: "NFD variant of listed name", permit: multi, link: "cafe\u0301/a/l", target: "../b", accept: true},
		{name: "NFD uppercase variant", permit: multi, link: "CAFE\u0301/a/l", target: "../b", accept: true},
		{name: "NFD link NFC target", permit: multi, link: "cafe\u0301/a/l", target: "../../caf\u00c9/b", accept: true},
		{name: "NFD variant escape", permit: multi, link: "cafe\u0301/a/l", target: "../../b"},
		{name: "unaccented near-match", permit: multi, link: "cafe/a/l", target: "../b"},

		// 11.10: near-match components are not package-output names.
		{name: "suffix near-match", permit: nodeOnly, link: "node_modules2/a/l", target: "../b"},
		{name: "prefix near-match", permit: nodeOnly, link: "my_node_modules/a/l", target: "../b"},
		{name: "dotted near-match", permit: nodeOnly, link: "node_modules.bak/a/l", target: "../b"},

		// 11.11: a near-match ancestor never becomes the tree.
		{name: "near-match above real tree escape", permit: nodeOnly, link: "my_node_modules/node_modules/a/l", target: "../../b"},
		{name: "near-match above real tree inside", permit: nodeOnly, link: "my_node_modules/node_modules/a/l", target: "../b", accept: true},
		{name: "near-match above real tree to tree", permit: nodeOnly, link: "my_node_modules/node_modules/a/l", target: "..", accept: true},

		// 11.12: pnpm workspace links that leave the tree stay rejected (D-31).
		{name: "pnpm workspace link", permit: multi, link: "node_modules/@scope/pkg", target: "../../packages/pkg"},
		{name: "pnpm workspace link unscoped", permit: multi, link: "node_modules/pkg", target: "../packages/pkg"},
		{name: "pnpm store link inside tree", permit: multi, link: "node_modules/@scope/pkg", target: "../.pnpm/@scope+pkg@1.0.0/node_modules/@scope/pkg", accept: true},
	}
}

func TestCheckSymlinkTable(t *testing.T) {
	for _, r := range symunitRows(t) {
		t.Run(r.name, func(t *testing.T) {
			err := r.permit.CheckSymlink(r.link, r.target)
			if r.accept {
				if err != nil {
					t.Fatalf("CheckSymlink(%q, %q) = %v, want nil", r.link, r.target, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("CheckSymlink(%q, %q) = nil, want a rejection", r.link, r.target)
			}
			if !errors.Is(err, errBadSymlink) {
				t.Errorf("error %v does not wrap errBadSymlink", err)
			}
			if r.badPath && !errors.Is(err, ErrBadPath) {
				t.Errorf("error %v does not wrap ErrBadPath", err)
			}
			// 11.9: the same inputs give the same result.
			if again := r.permit.CheckSymlink(r.link, r.target); again == nil || again.Error() != err.Error() {
				t.Errorf("second call gave %v, first gave %v", again, err)
			}
		})
	}
}

// TestCheckSymlinkTableCoversVerdicts keeps the table from drifting into all-accept or all-reject.
func TestCheckSymlinkTableCoversVerdicts(t *testing.T) {
	var acc, rej int
	for _, r := range symunitRows(t) {
		if r.accept {
			acc++
		} else {
			rej++
		}
	}
	if acc == 0 || rej == 0 {
		t.Fatalf("table has %d accepted and %d rejected rows; want both", acc, rej)
	}
}

// TestCheckSymlinkIgnoresFilesystem checks 11.9: the verdict for paths that exist in the working directory (this
// package's own sources) and for ones that do not depends only on the strings.
func TestCheckSymlinkIgnoresFilesystem(t *testing.T) {
	multi, _, _ := symunitPermits(t)
	for _, target := range []string{"symlink.go", "../symlink.go", "testdata", "no-such-file-anywhere"} {
		got := multi.CheckSymlink("node_modules/a/l", target)
		want := multi.CheckSymlink("node_modules/a/l", strings.ReplaceAll(target, "symlink.go", "zz-missing.go"))
		if (got == nil) != (want == nil) {
			t.Errorf("target %q: verdict %v differs from missing-file twin %v", target, got, want)
		}
	}
}

// TestCheckSymlinkErrorTextOmitsInputs checks that rejection text never echoes the link path or the target.
func TestCheckSymlinkErrorTextOmitsInputs(t *testing.T) {
	const marker = "zqx7symunitmarker"
	multi, _, none := symunitPermits(t)
	long := marker + "/" + symunitTarget(maxSymlinkTargetBytes)
	cases := []struct {
		name   string
		permit Permit
		link   string
		target string
	}{
		{"no tree", none, marker + "/a/l", "../" + marker},
		{"climbs above root", multi, "node_modules/" + marker + "/l", "../../../" + marker},
		{"leaves tree", multi, "node_modules/" + marker + "/l", "../../" + marker},
		{"absolute target", multi, marker + "/l", "/" + marker},
		{"NUL in target", multi, marker + "/l", marker + "\x00"},
		{"invalid UTF-8 in target", multi, marker + "/l", marker + "\xff"},
		{"empty component", multi, marker + "/l", marker + "//x"},
		{"trailing slash", multi, marker + "/l", marker + "/"},
		{"over length", multi, marker + "/l", long},
		{"case-unstable target component", multi, marker + "/l", strings.ToUpper(marker) + "\u0131"},
		{"long target component", multi, marker + "/l", marker + strings.Repeat("x", 256)},
		{"bad link path", multi, "/" + strings.ToUpper(marker) + "/l", "x"},
		{"case-unstable link path", multi, marker + "\u0131/l", "x"},
		{"dot only", multi, marker + "/l", "./."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.permit.CheckSymlink(c.link, c.target)
			if err == nil {
				t.Fatalf("CheckSymlink accepted; want a rejection")
			}
			if msg := strings.ToLower(err.Error()); strings.Contains(msg, marker) {
				t.Errorf("error text %q contains the marker from the link path or target", err.Error())
			}
		})
	}
}
