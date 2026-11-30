"""Shared helper for the Kiro hook scripts: find what changed since HEAD, using git.

Hooks run from the project root. Kiro's save-event JSON is not parsed, so the scripts do not
depend on its field names. Everything here is best effort and read-only.

added_lines() yields (path, lineno, text, prev_text) for:
  - each line added or changed since HEAD in a tracked file, and
  - every line of an untracked file (not ignored by git).
prev_text is the line above in the working-tree file, for "marker on the line above" checks.

Skipped: deleted files, symlinks and other non-regular files, files over 1 MiB, binary files.
Outside a git repository nothing is yielded.
"""
import os
import re
import stat
import subprocess

MAX_BYTES = 1 << 20
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _git(*args):
    return subprocess.run(["git", *args], capture_output=True)


def _split_z(data):
    return [p.decode("utf-8", "surrogateescape") for p in data.split(b"\0") if p]


def changed_paths():
    """Return (modified, untracked) path lists, relative to the current directory."""
    if _git("rev-parse", "--is-inside-work-tree").stdout.strip() != b"true":
        return [], []
    if _git("rev-parse", "-q", "--verify", "HEAD").returncode == 0:
        modified = _split_z(
            _git("diff", "--name-only", "-z", "--diff-filter=d", "--relative", "HEAD").stdout
        )
        untracked = _split_z(_git("ls-files", "-z", "--others", "--exclude-standard").stdout)
    else:  # no commits yet: everything is new
        modified = []
        untracked = _split_z(
            _git("ls-files", "-z", "--cached", "--others", "--exclude-standard").stdout
        )
    return modified, untracked


def read_lines(path):
    """Lines of a regular, text, small file, or None. Never follows a symlink."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
            return None
        with open(path, "rb") as f:
            data = f.read(MAX_BYTES + 1)
    except OSError:
        return None
    if len(data) > MAX_BYTES or b"\0" in data:
        return None
    lines = data.decode("utf-8", "replace").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def _prev(lines, lineno):
    return lines[lineno - 2] if 2 <= lineno <= len(lines) + 1 else ""


def added_lines(include=lambda path: True):
    modified, untracked = changed_paths()
    for path in modified:
        if not include(path):
            continue
        lines = read_lines(path)
        if lines is None:
            continue
        diff = _git(
            "diff", "-U0", "--no-color", "--no-ext-diff", "--relative", "HEAD", "--", path
        ).stdout.decode("utf-8", "replace")
        lineno = None  # file headers come before the first hunk and are skipped
        for row in diff.split("\n"):
            hunk = _HUNK.match(row)
            if hunk:
                lineno = int(hunk.group(1))
            elif lineno is not None and row.startswith("+"):
                yield path, lineno, row[1:], _prev(lines, lineno)
                lineno += 1
    for path in untracked:
        if not include(path):
            continue
        lines = read_lines(path)
        if lines is None:
            continue
        for i, text in enumerate(lines, start=1):
            yield path, i, text, _prev(lines, i)
