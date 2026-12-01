#!/usr/bin/env python3
"""Kiro PostFileSave hook: flag host filesystem access that bypasses capfs.

Rule (.kiro/steering/security-invariants.md): all project file access goes through
internal/capfs, which uses O_NOFOLLOW_ANY. Two scopes:

internal/policy/ (full-file scan): every line of every non-test .go file present in the working
tree is checked, whether the file is untracked, changed or committed and unchanged since HEAD,
and with or without git. policy never touches host files, so the marker below is not accepted
there: any occurrence of it (code, comment or string) is itself reported.

Rest of internal/ and cmd/airlock/ (changed-lines scan): a tripwire for review, not a proof.
Only lines added since HEAD are checked. If a flagged path is not under the project directory
(config, state, assets, cache), say so with a comment on the same line or the line above:

    // airlock:allow-host-fs <reason>

Not checked: internal/capfs/, *_test.go, testdata/ under internal/policy/, cmd/airlock-init/
(the guest is a separate trust domain). Symlinks, binary files and files over 1 MiB are skipped.
Runs from the project root. The hook's JSON event on stdin is ignored.
Clean: no output, exit 0. Findings: stderr, exit 1 (Kiro passes stderr to the agent).
"""
import os
import re
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kiro_changed  # noqa: E402

MARKER = "airlock:allow-host-fs"
POLICY_DIR = "internal/policy"
OS_CALLS = (
    "Open|OpenFile|Stat|Lstat|ReadFile|ReadDir|WriteFile|Create|Mkdir|MkdirAll|"
    "Remove|RemoveAll|Rename|Symlink|Readlink|Chmod|Chtimes"
)
PATTERNS = [
    ("os file call", re.compile(rf"\bos\.(?:{OS_CALLS})\(")),
    ("filepath.EvalSymlinks/Walk/WalkDir", re.compile(r"\bfilepath\.(?:EvalSymlinks|Walk|WalkDir)\(")),
    ("O_NOFOLLOW only guards the last component; use O_NOFOLLOW_ANY", re.compile(r"\bO_NOFOLLOW\b")),
]
POLICY_MARKER_RULE = f"{MARKER} is not allowed in {POLICY_DIR}/"
# internal/policy/ is scanned in full by policy_lines(), so the changed-lines scan skips it.
# cmd/airlock-init/ is out of scope: in_scope() only accepts cmd/airlock/.
EXEMPT_PREFIXES = ("internal/capfs/", POLICY_DIR + "/")


def is_go_source(path):
    return path.endswith(".go") and not path.endswith("_test.go")


def in_scope(path):
    p = path.replace(os.sep, "/")
    if not is_go_source(p):
        return False
    if p.startswith(EXEMPT_PREFIXES):
        return False
    return p.startswith("internal/") or p.startswith("cmd/airlock/")


def policy_lines():
    """Yield (path, lineno, text, prev_text) for every line of every non-test .go file under
    internal/policy/ in the working tree, independent of git. Symlinked directories are not
    entered; testdata/ and directories Go ignores (leading "." or "_") are skipped."""
    try:
        if not stat.S_ISDIR(os.lstat(POLICY_DIR).st_mode):
            return
    except OSError:
        return
    for dirpath, dirnames, filenames in os.walk(POLICY_DIR):
        dirnames[:] = sorted(
            d for d in dirnames if d != "testdata" and not d.startswith((".", "_"))
        )
        for name in sorted(filenames):
            if not is_go_source(name):
                continue
            path = os.path.join(dirpath, name).replace(os.sep, "/")
            lines = kiro_changed.read_lines(path)  # None for symlinks, binary and huge files
            if lines is None:
                continue
            for i, text in enumerate(lines, start=1):
                yield path, i, text, lines[i - 2] if i >= 2 else ""


def code_part(text):
    cut = text.find("//")
    return text if cut < 0 else text[:cut]


def pattern_rule(text):
    code = code_part(text)
    for rule, pattern in PATTERNS:
        if pattern.search(code):
            return rule
    return None


def finding(path, lineno, text, rule):
    return f"{path}:{lineno}: {text.strip()[:120]}   [{rule}]"


def main():
    hits = []
    policy_hit = False
    for path, lineno, text, _prev in policy_lines():
        # The marker never exempts a line here; it is a violation in itself.
        rule = POLICY_MARKER_RULE if MARKER in text else pattern_rule(text)
        if rule:
            hits.append(finding(path, lineno, text, rule))
            policy_hit = True
    for path, lineno, text, prev in kiro_changed.added_lines(in_scope):
        if MARKER in text or MARKER in prev:
            continue
        rule = pattern_rule(text)
        if rule:
            hits.append(finding(path, lineno, text, rule))
    if not hits:
        return 0
    print(
        "Host filesystem access outside capfs (rule: project file access goes through internal/capfs):",
        file=sys.stderr,
    )
    for line in hits:
        print("  " + line, file=sys.stderr)
    print(
        "If the path is not under the project directory (config, state, assets, cache), add this on the\n"
        "same line or the line above:   // airlock:allow-host-fs <reason>",
        file=sys.stderr,
    )
    if policy_hit:
        print(
            f"The marker is not accepted in {POLICY_DIR}/: that package must not touch host files at all.",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
