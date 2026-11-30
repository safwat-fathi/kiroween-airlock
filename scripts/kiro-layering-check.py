#!/usr/bin/env python3
"""Kiro PostFileSave hook: check Go package layering.

A package may import only packages in lower layers (table in
.kiro/steering/structure.md). Keep ALLOWED below in sync with that table.

Runs from the project root. The hook's JSON event on stdin is ignored.
Clean: no output, exit 0. Findings: stderr, exit 1 (Kiro passes stderr to the agent).
"""
import json
import os
import subprocess
import sys

ANY_INTERNAL = "any internal/*"

# package (relative to the module root) -> internal packages it may import
ALLOWED = {
    "internal/policy": frozenset(),
    "internal/capfs": frozenset(),
    "internal/quota": frozenset(),
    "internal/audit": frozenset(),
    "internal/proto": frozenset(),
    "internal/vm": frozenset(),
    "internal/journal": frozenset({"internal/capfs", "internal/quota", "internal/policy"}),
    "internal/p9fs": frozenset(
        {"internal/policy", "internal/capfs", "internal/journal", "internal/quota"}
    ),
    "internal/egress": frozenset({"internal/policy"}),
    "internal/gate": frozenset(
        {
            "internal/policy",
            "internal/capfs",
            "internal/quota",
            "internal/journal",
            "internal/p9fs",
            "internal/proto",
        }
    ),
    "cmd/airlock": ANY_INTERNAL,
    "cmd/airlock-init": frozenset({"internal/proto"}),
}

HOST = {}
GUEST = {"GOOS": "linux", "GOARCH": "arm64", "CGO_ENABLED": "0"}


def go_env(extra):
    env = dict(os.environ)
    env.setdefault("DEVELOPER_DIR", "/Library/Developer/CommandLineTools")
    env["GOPROXY"] = "off"  # a hook must never reach the network
    env.update(extra)
    return env


def module_path():
    p = subprocess.run(
        ["go", "list", "-m"], capture_output=True, text=True, env=go_env(HOST)
    )
    lines = p.stdout.strip().splitlines()
    if p.returncode != 0 or not lines:
        raise RuntimeError("go list -m failed: " + (p.stderr.strip() or "no output"))
    return lines[0]


def list_packages(extra):
    p = subprocess.run(
        ["go", "list", "-e", "-json=ImportPath,Imports", "./..."],
        capture_output=True,
        text=True,
        env=go_env(extra),
    )
    decoder = json.JSONDecoder()
    text = p.stdout
    pos = 0
    pkgs = []
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        obj, pos = decoder.raw_decode(text, pos)
        pkgs.append(obj)
    if p.returncode != 0 and not pkgs:
        raise RuntimeError("go list failed: " + (p.stderr.strip() or "no output"))
    return pkgs


def relative(path, module):
    if path.startswith(module + "/"):
        return path[len(module) + 1 :]
    return None


def describe(allowed):
    if allowed == ANY_INTERNAL:
        return "may import any internal/* package"
    if not allowed:
        return "may import no internal package"
    return "may import only " + ", ".join(sorted(allowed))


def check(module):
    imports = {}  # package -> set of module-internal imports, host and guest builds merged
    for extra in (HOST, GUEST):
        for pkg in list_packages(extra):
            rel = relative(pkg["ImportPath"], module)
            if rel is None:
                continue
            deps = imports.setdefault(rel, set())
            for imp in pkg.get("Imports") or []:
                dep = relative(imp, module)
                if dep is not None:
                    deps.add(dep)

    problems = []
    for rel in sorted(imports):
        if not (rel.startswith("internal/") or rel.startswith("cmd/")):
            continue
        if rel not in ALLOWED:
            problems.append(
                f"{rel} is not in the layering table. Add it to "
                ".kiro/steering/structure.md and to ALLOWED in scripts/kiro-layering-check.py."
            )
            continue
        allowed = ALLOWED[rel]
        for dep in sorted(imports[rel]):
            if allowed == ANY_INTERNAL:
                if dep.startswith("internal/"):
                    continue
            elif dep in allowed:
                continue
            problems.append(f"{rel} imports {dep}, but {rel} {describe(allowed)}.")
    return problems


def main():
    if not os.path.isfile("go.mod"):
        return 0
    try:
        problems = check(module_path())
    except (RuntimeError, ValueError, OSError) as err:
        print(f"layering check could not run: {err}", file=sys.stderr)
        return 1
    if problems:
        print("Go layering violations (rules: .kiro/steering/structure.md):", file=sys.stderr)
        for line in problems:
            print("  " + line, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
