package journal

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"airlock/internal/policy"
)

// Unit tests of Summarize (task 11.2). The file carries no build constraint: Summarize imports only internal/policy.
//
// Criteria covered: 21.2 (TestSummarizeMatchesCanonicalComponents), 21.3 (TestSummarizeNestedTreesUseTheOutermost),
// 21.4 (TestSummarizeItemAtTreeDirectoryCountsInItsTree), 21.7 (TestSummarizeWorkedExample), 21.8
// (TestIndividuallyReturnsEveryItem), 21.9 (TestSummarizeCanonicalErrorStaysIndividual), 21.10
// (TestSummarizeNoItemsNoSummary).

// sumPermit parses a permit document that lists the given package-output names.
func sumPermit(t testing.TB, names ...string) policy.Permit {
	t.Helper()
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = fmt.Sprintf("%q", n)
	}
	p, err := policy.Parse([]byte("package_outputs = [" + strings.Join(quoted, ", ") + "]\n"))
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	return p
}

// sumItem is an Item with the same Orig as Path.
func sumItem(kind Kind, path string) Item {
	return Item{Kind: kind, Path: path, Orig: path, Text: "text of " + path}
}

func TestSummarizeWorkedExample(t *testing.T) {
	permit := sumPermit(t, "node_modules", "vendor", ".venv")
	items := []Item{
		sumItem(KindAdded, "node_modules/x/index.js"),
		sumItem(KindAdded, "node_modules/x/package.json"),
		sumItem(KindRemoved, "node_modules/old/a.js"),
		sumItem(KindRenamed, "node_modules/new"),
		sumItem(KindModified, "node_modules/y/a.js"),
		sumItem(KindAdded, "a/vendor/autoload.php"),
		sumItem(KindModeChanged, "a/vendor/bin"),
		sumItem(KindAdded, "b/.venv/bin/python"),
		sumItem(KindModified, "src/main.go"),
		sumItem(KindAdded, "docs/new.md"),
	}
	before := append([]Item(nil), items...)
	got := Summarize(items, permit)
	wantEntries := []Entry{
		Summary{Tree: "a/vendor", Added: 1, Other: 1},
		Summary{Tree: "b/.venv", Added: 1},
		sumItem(KindAdded, "docs/new.md"),
		Summary{Tree: "node_modules", Added: 2, Removed: 1, Renamed: 1, Other: 1},
		sumItem(KindModified, "src/main.go"),
	}
	if !reflect.DeepEqual(got, wantEntries) {
		t.Fatalf("Summarize =\n%v\nwant\n%v", got, wantEntries)
	}
	if !reflect.DeepEqual(items, before) {
		t.Fatalf("Summarize changed its input")
	}
}

func TestSummarizeMatchesCanonicalComponents(t *testing.T) {
	permit := sumPermit(t, "node_modules")
	cases := []struct {
		path string
		tree string // "" means the item stays individual
	}{
		{"node_modules/a", "node_modules"},
		{"Node_Modules/a", "Node_Modules"}, // the canonical form matches; the tree keeps the original spelling
		{"NODE_MODULES", "NODE_MODULES"},   // the tree directory itself
		{"x/Node_Modules/y/z", "x/Node_Modules"},
		{"node_modules2/a", ""},
		{"my_node_modules/a", ""},
		{"xnode_modules", ""},
		{"node_module/a", ""},
		{"a/b/c", ""},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			got := Summarize([]Item{sumItem(KindAdded, c.path)}, permit)
			if c.tree == "" {
				if want := []Entry{sumItem(KindAdded, c.path)}; !reflect.DeepEqual(got, want) {
					t.Fatalf("Summarize = %v, want the item unchanged", got)
				}
				return
			}
			if want := []Entry{Summary{Tree: c.tree, Added: 1}}; !reflect.DeepEqual(got, want) {
				t.Fatalf("Summarize = %v, want %v", got, want)
			}
		})
	}
}

func TestSummarizeNestedTreesUseTheOutermost(t *testing.T) {
	permit := sumPermit(t, "node_modules", "vendor")
	items := []Item{
		sumItem(KindAdded, "node_modules/a/node_modules/b/index.js"),
		sumItem(KindRemoved, "vendor/node_modules/c.js"),
		sumItem(KindAdded, "app/vendor/x/vendor/y"),
		sumItem(KindAdded, "node_modules/vendor"),
	}
	got := Summarize(items, permit)
	want := []Entry{
		Summary{Tree: "app/vendor", Added: 1},
		Summary{Tree: "node_modules", Added: 2},
		Summary{Tree: "vendor", Removed: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Summarize = %v, want %v", got, want)
	}
}

func TestSummarizeItemAtTreeDirectoryCountsInItsTree(t *testing.T) {
	permit := sumPermit(t, "node_modules")
	items := []Item{
		sumItem(KindAdded, "node_modules"),
		sumItem(KindAdded, "node_modules/a"),
		sumItem(KindModeChanged, "p/node_modules"),
	}
	got := Summarize(items, permit)
	want := []Entry{
		Summary{Tree: "node_modules", Added: 2},
		Summary{Tree: "p/node_modules", Other: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Summarize = %v, want %v", got, want)
	}
	for _, e := range got {
		if _, ok := e.(Item); ok {
			t.Fatalf("a separate item was returned for a tree directory: %v", e)
		}
	}
}

func TestSummarizeCanonicalErrorStaysIndividual(t *testing.T) {
	permit := sumPermit(t, "node_modules")
	bad := []string{
		"node_modules/a\x00b",                      // a control rune
		"node_modules/\xff",                        // invalid UTF-8
		"/node_modules/a",                          // absolute
		"node_modules//a",                          // empty component
		"node_modules/../a",                        // dot-dot
		"node_modules/" + strings.Repeat("a", 300), // component over 255 bytes
	}
	var items []Item
	for _, p := range bad {
		if _, err := policy.Canonical(p); err == nil {
			t.Fatalf("test setup: Canonical accepted %q", p)
		}
		items = append(items, sumItem(KindAdded, p))
	}
	items = append(items, sumItem(KindAdded, "node_modules/ok"))
	got := Summarize(items, permit)
	var individual int
	var sums []Summary
	for _, e := range got {
		switch v := e.(type) {
		case Item:
			individual++
		case Summary:
			sums = append(sums, v)
		}
	}
	if individual != len(bad) {
		t.Fatalf("%d items stayed individual, want %d: %v", individual, len(bad), got)
	}
	if want := []Summary{{Tree: "node_modules", Added: 1}}; !reflect.DeepEqual(sums, want) {
		t.Fatalf("summaries = %v, want %v (a rejected path is never counted)", sums, want)
	}
}

func TestSummarizeNoItemsNoSummary(t *testing.T) {
	permit := sumPermit(t, "node_modules", "vendor")
	if got := Summarize(nil, permit); len(got) != 0 {
		t.Fatalf("Summarize(nil) = %v, want nothing", got)
	}
	// Only items outside every tree: no Summary appears.
	got := Summarize([]Item{sumItem(KindAdded, "src/a"), sumItem(KindRemoved, "src/b")}, permit)
	for _, e := range got {
		if _, ok := e.(Summary); ok {
			t.Fatalf("Summarize made a Summary for no tree item: %v", got)
		}
	}
	if len(got) != 2 {
		t.Fatalf("Summarize = %v, want the two items", got)
	}
}

func TestSummarizeWithNoPackageNamesChangesNothing(t *testing.T) {
	permit := sumPermit(t)
	items := []Item{sumItem(KindAdded, "node_modules/a"), sumItem(KindAdded, "b")}
	got := Summarize(items, permit)
	want := []Entry{sumItem(KindAdded, "b"), sumItem(KindAdded, "node_modules/a")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Summarize = %v, want %v", got, want)
	}
}

func TestSummarizeOrdersByBytesThenKind(t *testing.T) {
	permit := sumPermit(t, "vendor")
	items := []Item{
		sumItem(KindRemoved, "b"),
		sumItem(KindAdded, "b"),
		sumItem(KindAdded, "a/b"),
		sumItem(KindAdded, "a-b"),
		sumItem(KindAdded, "B"),
		sumItem(KindAdded, "vendor/x"),
	}
	got := Summarize(items, permit)
	var keys []string
	for _, e := range got {
		keys = append(keys, e.sortPath())
	}
	want := []string{"B", "a-b", "a/b", "b", "b", "vendor"}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("order = %q, want %q", keys, want)
	}
	// The two items at b are ordered by kind: added before removed.
	if got[3].(Item).Kind != KindAdded || got[4].(Item).Kind != KindRemoved {
		t.Fatalf("equal paths not ordered by kind: %v", got[3:5])
	}
}

func TestIndividuallyReturnsEveryItem(t *testing.T) {
	items := []Item{
		sumItem(KindAdded, "node_modules/b"),
		sumItem(KindAdded, "node_modules/a"),
		sumItem(KindRemoved, "z"),
	}
	got := individually(items)
	want := []Entry{items[1], items[0], items[2]}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("individually = %v, want %v", got, want)
	}
	if len(individually(nil)) != 0 {
		t.Fatalf("individually(nil) is not empty")
	}
}

func TestItemAndSummaryAreEntries(t *testing.T) {
	var e Entry = Item{Path: "p"}
	if e.sortPath() != "p" {
		t.Fatalf("Item.sortPath = %q", e.sortPath())
	}
	e = Summary{Tree: "t"}
	if e.sortPath() != "t" {
		t.Fatalf("Summary.sortPath = %q", e.sortPath())
	}
}
