#!/usr/bin/env python3
"""Kiro PostFileSave hook: flag host filesystem access that bypasses capfs.

Rule (.kiro/steering/security-invariants.md): all project file access goes through
internal/capfs, which uses O_NOFOLLOW_ANY. This is a tripwire for review, not a proof: only
lines added since HEAD are checked. If a flagged path is not under the project directory
(config, state, assets, cache), say so with a comment on the same line or the line above:

    // airlock:allow-host-fs <reason>

Not checked: internal/capfs/, *_test.go, cmd/airlock-init/ (the guest is a separate trust
domain). Runs from the project root. The hook's JSON event on stdin is ignored.
Clean: no output, exit 0. Findings: stderr, exit 1 (Kiro passes stderr to the agent).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kiro_changed  # noqa: E402

MARKER = "airlock:allow-host-fs"
OS_CALLS = (
    "Open|OpenFile|Stat|Lstat|ReadFile|ReadDir|WriteFile|Create|Mkdir|MkdirAll|"
    "Remove|RemoveAll|Rename|Symlink|Readlink|Chmod|Chtimes"
)
PATTERNS = [
    ("os file call", re.compile(rf"\bos\.(?:{OS_CALLS})\(")),
    ("filepath.EvalSymlinks/Walk/WalkDir", re.compile(r"\bfilepath\.(?:EvalSymlinks|Walk|WalkDir)\(")),
    ("O_NOFOLLOW only guards the last component; use O_NOFOLLOW_ANY", re.compile(r"\bO_NOFOLLOW\b")),
]
EXEMPT_PREFIXES = ("internal/capfs/",)  # cmd/airlock-init/ is out of scope: in_scope() only accepts cmd/airlock/


def in_scope(path):
    p = path.replace(os.sep, "/")
    if not p.endswith(".go") or p.endswith("_test.go"):
        return False
    if p.startswith(EXEMPT_PREFIXES):
        return False
    return p.startswith("internal/") or p.startswith("cmd/airlock/")


def code_part(text):
    cut = text.find("//")
    return text if cut < 0 else text[:cut]


def main():
    hits = []
    for path, lineno, text, prev in kiro_changed.added_lines(in_scope):
        if MARKER in text or MARKER in prev:
            continue
        code = code_part(text)
        for rule, pattern in PATTERNS:
            if pattern.search(code):
                hits.append(f"{path}:{lineno}: {text.strip()[:120]}   [{rule}]")
                break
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
    return 1


if __name__ == "__main__":
    sys.exit(main())
