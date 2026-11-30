#!/usr/bin/env python3
"""Kiro PostFileSave hook: flag credentials that were just written to a file.

airlock brokers real API keys, so a real key must never land in the repo: not in code, tests,
fixtures or docs. Checks lines added since HEAD and the whole of untracked files, in every
text file. The report names file, line and kind of secret; it never prints the match.

If a value is a fake on purpose (a test fixture), put this on the same line or the line above:

    airlock:allow-secret <reason>

Runs from the project root. The hook's JSON event on stdin is ignored.
Clean: no output, exit 0. Findings: stderr, exit 1 (Kiro passes stderr to the agent).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kiro_changed  # noqa: E402

MARKER = "airlock:allow-secret"
PATTERNS = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenRouter API key", re.compile(r"sk-or-v1-[0-9a-f]{40,}")),
    ("OpenAI-style API key", re.compile(r"\bsk-[A-Za-z0-9]{32,}")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    (
        "private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    ),
]


def main():
    hits = []
    for path, lineno, text, prev in kiro_changed.added_lines():
        if MARKER in text or MARKER in prev:
            continue
        for name, pattern in PATTERNS:
            if pattern.search(text):
                hits.append(f"{path}:{lineno}: {name}")
                break
    if not hits:
        return 0
    print("Possible credentials written to the repo (the matches are not shown):", file=sys.stderr)
    for line in hits:
        print("  " + line, file=sys.stderr)
    print(
        "If a value is real: remove it, rotate the key, and keep keys in macOS Keychain or AIRLOCK_* env vars.\n"
        "If it is a fake on purpose, add this on the same line or the line above:   airlock:allow-secret <reason>",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
