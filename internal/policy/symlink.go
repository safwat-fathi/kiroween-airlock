package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// errBadSymlink is wrapped by every error CheckSymlink returns.
var errBadSymlink = errors.New("policy: symlink rejected")

// maxSymlinkTargetBytes caps a symlink target (Requirement 11.1, D-32).
const maxSymlinkTargetBytes = 4095

// CheckSymlink reports whether a symlink at linkPath (relative to the project root) with the given target may be
// created. It returns nil to accept and a non-nil error to reject (Requirement 11.8). It decides from linkPath,
// target and the Permit's package-output names only and never reads the filesystem (Requirement 11.9). It only
// validates: the caller stores the target string unchanged.
//
// The target is rejected when it is empty, over 4,095 bytes, not valid UTF-8, absolute, or holds a NUL or other
// Rejected_Rune, an empty component (from "//" or a trailing "/", including "./"), or a component other than "."
// and ".." that Canonical rejects. Its "." components are dropped (D-30), and an empty Collapsed_Target ("." or
// "./.") is rejected. The link path is rejected when Canonical rejects it or it is the project root itself.
//
// A target with no ".." component is then accepted. A target with a ".." component needs the link path's
// Outermost_Package_Output_Tree: the shortest of the link's parent and the directories above it whose last
// canonical component equals a listed package-output name exactly (the link itself excluded; "node_modules2" does
// not count). The Lexical_Resolution of the Collapsed_Target against the link's parent must not climb above the
// root, and must equal that tree or be a Component_Descendant of it. All comparisons use Canonical_Form
// components. pnpm workspace links that leave the tree stay rejected (D-31).
//
// Error text names reasons, byte offsets and component indexes only, never the link path or the target.
func (p Permit) CheckSymlink(linkPath, target string) error {
	collapsed, hasDotDot, err := collapseTarget(target)
	if err != nil {
		return err
	}
	canonLink, err := Canonical(linkPath)
	if err != nil {
		return fmt.Errorf("%w: link path: %w", errBadSymlink, err)
	}
	if canonLink == "" {
		return badSymlink("link path is the project root")
	}
	if !hasDotDot {
		return nil
	}
	linkComps := strings.Split(canonLink, "/")
	parent := linkComps[:len(linkComps)-1]
	tree := p.outermostTree(parent)
	if tree < 0 {
		return badSymlink("target has a \"..\" component and the link path has no package-output ancestor")
	}
	resolved, ok := resolveLexically(parent, collapsed)
	if !ok {
		return badSymlink("target climbs above the project root")
	}
	if len(resolved) < tree || !slices.Equal(resolved[:tree], parent[:tree]) {
		return badSymlink("target leaves the outermost package-output tree")
	}
	return nil
}

// collapseTarget validates target and returns its Collapsed_Target as Canonical_Form components, with every "."
// dropped and every ".." kept. hasDotDot reports whether a ".." component is present.
func collapseTarget(target string) (comps []string, hasDotDot bool, err error) {
	switch {
	case target == "":
		return nil, false, badSymlink("target is empty")
	case len(target) > maxSymlinkTargetBytes:
		return nil, false, badSymlink("target is %d bytes, over the %d-byte limit", len(target), maxSymlinkTargetBytes)
	case !utf8.ValidString(target):
		return nil, false, badSymlink("target is not valid UTF-8")
	case target[0] == '/':
		return nil, false, badSymlink("target is absolute")
	}
	for off, r := range target {
		if isRejectedRune(r) { // includes NUL (Cc)
			return nil, false, badSymlink("target contains rejected rune %U at byte %d", r, off)
		}
	}
	for i, c := range strings.Split(target, "/") {
		switch c {
		case "":
			return nil, false, badSymlink("target component %d is empty", i)
		case ".":
			continue
		case "..":
			hasDotDot = true
			comps = append(comps, c)
			continue
		}
		canon, err := Canonical(c)
		if err != nil {
			return nil, false, fmt.Errorf("%w: target component %d: %w", errBadSymlink, i, err)
		}
		comps = append(comps, canon)
	}
	if len(comps) == 0 {
		return nil, false, badSymlink("target has only \".\" components")
	}
	return comps, hasDotDot, nil
}

// outermostTree returns the length n of the shortest prefix parent[:n] (n >= 1) whose last component equals a
// listed package-output name, or -1 if there is none. Both sides are Canonical_Form, so equality is exact.
func (p Permit) outermostTree(parent []string) int {
	for i, c := range parent {
		if slices.Contains(p.pkgOut, c) {
			return i + 1
		}
	}
	return -1
}

// resolveLexically joins parent and the collapsed target components, letting each ".." remove the component before
// it. It reports false if a ".." has nothing left to remove, which means the resolution climbs above the root.
func resolveLexically(parent, target []string) ([]string, bool) {
	out := slices.Clone(parent)
	for _, c := range target {
		if c == ".." {
			if len(out) == 0 {
				return nil, false
			}
			out = out[:len(out)-1]
			continue
		}
		out = append(out, c)
	}
	return out, true
}

func badSymlink(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errBadSymlink, fmt.Sprintf(format, args...))
}
