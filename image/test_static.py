"""Static data checks for the pinned inputs of the guest image pipeline.

Covers `image/pins/PINS`, `image/pins/alpine-keys/`, `image/pins/agent/`,
`image/pins/opencode/` and `testdata/bench/` (requirements 3, 4, 5 and 20,
and requirement 21 criterion 17). The checks read the committed files and make
no network access. Script and test lints are added to this file by task 13.2.

Every check is a function that returns a list of problems, so the tests can
run it twice: on the real data (it must return nothing) and on a synthetic
broken copy in a Temp_Dir (it must name the defect). A parser that silently
returned nothing would otherwise make the real-data tests pass for nothing.

Only the standard library and `alpine` (for `read_pins`) are imported.
"""

from __future__ import annotations

import ast
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:  # lets `python3 -m unittest image.test_static` import alpine
    sys.path.insert(0, HERE)

import alpine  # noqa: E402

IMAGE_DIR = HERE
REPO_ROOT = os.path.dirname(HERE)
PINS_PATH = os.path.join(IMAGE_DIR, "pins", "PINS")
KEY_DIR = os.path.join(IMAGE_DIR, "pins", "alpine-keys")
PIN_DIRS = {
    "image/pins/agent": os.path.join(IMAGE_DIR, "pins", "agent"),
    "image/pins/opencode": os.path.join(IMAGE_DIR, "pins", "opencode"),
    "testdata/bench": os.path.join(REPO_ROOT, "testdata", "bench"),
}
BENCH_DIR = PIN_DIRS["testdata/bench"]

OPENSSL = "/usr/bin/openssl"
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
PIN_FILES = ("package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml")
BENCH_ENTRIES_MIN = 441  # 490 minus 10 percent
BENCH_ENTRIES_MAX = 539  # 490 plus 10 percent

PIN_KEYS = (
    "ALPINE_BRANCH",
    "MINIROOTFS",
    "MINIROOTFS_SHA256",
    "PNPM_VERSION",
    "PNPM_SHA256",
)
PINS_MAX_BYTES = 4096
# Characters a shell would act on. None of them may appear in a PINS value.
SHELL_UNSAFE = " \t'\"$`;&|<>()*?#\\"

# Built from parts so no line of this file holds a full private-key header
# (scripts/kiro-secret-scan.py flags one).
PRIVATE_MARK = "PRIVATE" + " KEY"
PEM_BEGIN = "-----BEGIN PUBLIC KEY-----"
PEM_END = "-----END PUBLIC KEY-----"

EXACT_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")
KEY_FILE_RE = re.compile(r"[A-Za-z0-9@_+-][A-Za-z0-9@._+-]*[.]pub")
DEPENDENCY_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
FORBIDDEN_PACKAGE_KEYS = ("packageManager", "devEngines", "scripts")
FORBIDDEN_RESOLUTION_KEYS = ("type", "tarball", "repo", "commit", "directory")
EXPECTED_ARCHITECTURES = {"os": ["linux"], "cpu": ["arm64"], "libc": ["musl"]}


# ---------------------------------------------------------------------------
# Hermetic base class (written once per test file, never imported: DD-5)
# ---------------------------------------------------------------------------


def _no_network(*args, **kwargs):
    raise AssertionError("test attempted network access")


def _no_download(*args, **kwargs):
    raise AssertionError("test called alpine.download")


class HermeticTestCase(unittest.TestCase):
    """Temp_Dir, private environment, no sockets, no downloads."""

    def setUp(self):
        super().setUp()
        holder = tempfile.TemporaryDirectory(prefix="test_static.")
        self.addCleanup(holder.cleanup)
        self.tmp = os.path.realpath(holder.name)
        env = {
            "HOME": os.path.join(self.tmp, "home"),
            "AIRLOCK_STATE": os.path.join(self.tmp, "state"),
            "AIRLOCK_HOME": os.path.join(self.tmp, "airlock-home"),
            "AIRLOCK_CACHE": os.path.join(self.tmp, "airlock-cache"),
        }
        for path in env.values():
            os.makedirs(path)
        self._patch(mock.patch.dict(os.environ, env))
        self._patch(mock.patch.object(socket.socket, "connect", _no_network))
        self._patch(mock.patch.object(socket.socket, "connect_ex", _no_network))
        self._patch(mock.patch.object(socket, "create_connection", _no_network))
        self._patch(mock.patch.object(socket, "getaddrinfo", _no_network))
        # create=True: alpine.download is added by a later task.
        self._patch(mock.patch.object(alpine, "download", _no_download, create=True))

    def _patch(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def new_dir(self) -> str:
        return tempfile.mkdtemp(dir=self.tmp)

    def assertProblem(self, problems, fragment):
        self.assertTrue(
            any(fragment in problem for problem in problems),
            f"no problem mentions {fragment!r}; got {problems!r}",
        )


def write_file(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)


def read_text(path: str) -> str:
    with open(path, "rb") as handle:
        return handle.read().decode("utf-8")


def is_regular(path: str) -> bool:
    return not os.path.islink(path) and os.path.isfile(path)


# ---------------------------------------------------------------------------
# PINS (requirement 3)
# ---------------------------------------------------------------------------


def pins_problems(data: bytes) -> list[str]:
    """Check PINS bytes against requirement 3 criteria 1 to 3, 5 and 6."""
    problems: list[str] = []
    if len(data) > PINS_MAX_BYTES:
        problems.append(f"file is {len(data)} bytes, more than {PINS_MAX_BYTES}")
    if b"\r" in data:
        problems.append("carriage return found; lines must end in \\n")
    if data and not data.endswith(b"\n"):
        problems.append("last line is not terminated by \\n")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return problems + ["file is not valid UTF-8"]

    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    found: dict[str, list[str]] = {key: [] for key in PIN_KEYS}
    for number, line in enumerate(lines, start=1):
        if line == "" or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            problems.append(f"line {number}: not empty, a comment or KEY=VALUE")
        elif key not in found:
            problems.append(f"line {number}: unknown key {key!r}")
        else:
            found[key].append(value)

    values: dict[str, str] = {}
    for key in PIN_KEYS:
        if len(found[key]) != 1:
            problems.append(f"{key}: defined {len(found[key])} times, expected 1")
            continue
        value = found[key][0]
        if re.fullmatch(r"[A-Za-z0-9._-]+", value) is None:
            problems.append(f"{key}: value {value!r} is not [A-Za-z0-9._-]+")
            continue
        values[key] = value

    branch = re.fullmatch(r"v([0-9]+)\.([0-9]+)", values.get("ALPINE_BRANCH", ""))
    if "ALPINE_BRANCH" in values and branch is None:
        problems.append("ALPINE_BRANCH: does not match v<major>.<minor>")
    rootfs = re.fullmatch(
        r"alpine-minirootfs-([0-9]+)\.([0-9]+)\.([0-9]+)-aarch64\.tar\.gz",
        values.get("MINIROOTFS", ""),
    )
    if "MINIROOTFS" in values and rootfs is None:
        problems.append("MINIROOTFS: does not match alpine-minirootfs-<x.y.z>-aarch64.tar.gz")
    if branch and rootfs and branch.group(1, 2) != rootfs.group(1, 2):
        problems.append("MINIROOTFS: release does not match ALPINE_BRANCH")
    if "PNPM_VERSION" in values and not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", values["PNPM_VERSION"]):
        problems.append("PNPM_VERSION: does not match <major>.<minor>.<patch>")
    for key in ("MINIROOTFS_SHA256", "PNPM_SHA256"):
        if key in values and not re.fullmatch(r"[0-9a-f]{64}", values[key]):
            problems.append(f"{key}: not 64 lowercase hexadecimal digits")
    return problems


def literal_patterns(pins: dict[str, str]) -> dict[str, re.Pattern[bytes]]:
    """Byte patterns for the four pin literals (requirement 3 criterion 11)."""
    # A version is not a leak when it is part of a longer dotted number
    # (112.8.12 or 12.8.1.4), but "v12.8.1" and "(12.8.1)" are.
    version = rb"(?<![0-9.])" + re.escape(pins["PNPM_VERSION"].encode()) + rb"(?![0-9]|\.[0-9])"
    return {
        "MINIROOTFS": re.compile(re.escape(pins["MINIROOTFS"].encode())),
        "MINIROOTFS_SHA256": re.compile(re.escape(pins["MINIROOTFS_SHA256"].encode()), re.I),
        "PNPM_VERSION": re.compile(version),
        "PNPM_SHA256": re.compile(re.escape(pins["PNPM_SHA256"].encode()), re.I),
    }


def literal_problems(image_dir: str, pins_path: str, pins: dict[str, str]) -> list[str]:
    """List files below image_dir that hold a pin literal.

    Exempt: the PINS file, every test_*.py, __pycache__ and the git-ignored
    generated tree image_dir/cache (downloads and extracted archives).
    """
    patterns = literal_patterns(pins)
    problems: list[str] = []
    for dirpath, dirnames, filenames in os.walk(image_dir):  # does not follow symlinks
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d != "__pycache__" and not (dirpath == image_dir and d == "cache")
        )
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            if name.startswith("test_") and name.endswith(".py"):
                continue
            if path == pins_path or not is_regular(path):
                continue
            with open(path, "rb") as handle:
                data = handle.read()
            for key, pattern in patterns.items():
                if pattern.search(data):
                    problems.append(f"{os.path.relpath(path, image_dir)}: holds the {key} literal")
    return problems


# ---------------------------------------------------------------------------
# Key_Dir (requirement 4)
# ---------------------------------------------------------------------------


def key_name_problems(name: str) -> list[str]:
    problems = []
    if len(name.encode("utf-8")) > 255:
        problems.append("name is longer than 255 bytes")
    if KEY_FILE_RE.fullmatch(name) is None:
        problems.append("name does not match [A-Za-z0-9@_+-][A-Za-z0-9@._+-]*[.]pub")
    return problems


def pem_problems(text: str) -> list[str]:
    """Exactly one PEM PUBLIC KEY block and nothing else."""
    lines = text.splitlines()
    while lines and lines[-1] == "":
        lines.pop()
    problems = []
    if text.count(PEM_BEGIN) != 1 or text.count(PEM_END) != 1:
        problems.append(f"expected exactly one {PEM_BEGIN} block")
    if not lines or lines[0] != PEM_BEGIN or lines[-1] != PEM_END:
        problems.append("file does not start with BEGIN and end with END of one block")
    elif len(lines) < 3 or any(re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", l) is None for l in lines[1:-1]):
        problems.append("block body is empty or is not base64")
    return problems


def run_openssl(*args: str) -> subprocess.CompletedProcess:
    if not os.access(OPENSSL, os.X_OK):
        raise AssertionError(f"required tool is missing: {OPENSSL}")
    return subprocess.run(
        [OPENSSL, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        env={"PATH": SYSTEM_PATH},
        check=False,
    )


def key_file_problems(path: str) -> list[str]:
    try:
        text = read_text(path)
    except (OSError, UnicodeDecodeError) as exc:
        return [f"cannot read as UTF-8 text: {exc}"]
    problems = []
    if PRIVATE_MARK in text:
        problems.append(f"holds the text {PRIVATE_MARK!r}")
    problems.extend(pem_problems(text))
    result = run_openssl("rsa", "-pubin", "-noout", "-text", "-in", path)
    if result.returncode != 0:
        first = (result.stderr.strip().splitlines() or ["no message"])[0][:120]
        problems.append(f"openssl rsa -pubin exited {result.returncode}: {first}")
    else:
        bits = re.search(r"Public-Key: \((\d+) bit\)", result.stdout)
        if bits is None:
            problems.append("openssl did not report a key size")
        elif int(bits.group(1)) < 2048:
            problems.append(f"RSA key has {bits.group(1)} bits, fewer than 2048")
    return problems


def key_dir_problems(directory: str) -> list[str]:
    if os.path.islink(directory) or not os.path.isdir(directory):
        return [f"{directory}: not a real directory"]
    names = sorted(os.listdir(directory))
    problems = [] if names else ["holds no key file"]
    for name in names:
        path = os.path.join(directory, name)
        problems.extend(f"{name}: {p}" for p in key_name_problems(name))
        if not is_regular(path):
            problems.append(f"{name}: not a regular file")
            continue
        problems.extend(f"{name}: {p}" for p in key_file_problems(path))
    return problems


# ---------------------------------------------------------------------------
# Pin directories: agent, opencode, bench (requirements 5 and 20)
# ---------------------------------------------------------------------------


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def tree_problems(directory: str) -> list[str]:
    """The directory holds exactly the three pin files, all regular files."""
    if os.path.islink(directory) or not os.path.isdir(directory):
        return [f"{directory}: not a real directory"]
    problems = []
    names = sorted(os.listdir(directory))
    for name in names:
        if name not in PIN_FILES:
            problems.append(f"unexpected entry {name!r}")
        elif not is_regular(os.path.join(directory, name)):
            problems.append(f"{name}: not a regular file")
    for name in PIN_FILES:
        if name not in names:
            problems.append(f"missing file {name!r}")
    return problems


def package_json_problems(text: str) -> list[str]:
    try:
        document = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except ValueError as exc:
        return [f"not valid JSON: {exc}"]
    if not isinstance(document, dict):
        return ["top level is not an object"]
    problems = []
    if document.get("private") is not True:
        problems.append('"private" is not true')
    for key in FORBIDDEN_PACKAGE_KEYS:
        if key in document:
            problems.append(f"has a {key!r} key")
    dependencies = document.get("dependencies")
    if not isinstance(dependencies, dict) or not dependencies:
        problems.append('"dependencies" is missing or empty')
    for section in DEPENDENCY_SECTIONS:
        entries = document.get(section, {})
        if not isinstance(entries, dict):
            problems.append(f"{section!r} is not an object")
            continue
        for name, version in entries.items():
            if not isinstance(version, str) or EXACT_VERSION_RE.fullmatch(version) is None:
                problems.append(f"{section}: {name!r} is {version!r}, not an exact version")
    return problems


def workspace_problems(text: str) -> list[str]:
    """supportedArchitectures must be exactly os linux, cpu arm64, libc musl.

    Reads the flow form (`os: [linux]`) and the block form (`os:` then
    `- linux`), which pnpm accepts alike.
    """
    lines = text.split("\n")
    starts = [i for i, line in enumerate(lines) if line.rstrip() == "supportedArchitectures:"]
    if len(starts) != 1:
        return [f"expected one 'supportedArchitectures:' line at column 0, found {len(starts)}"]
    problems: list[str] = []
    found: dict[str, list[str]] = {}
    block_key = None
    for line in lines[starts[0] + 1 :]:
        if line.strip() == "":
            continue
        if not line.startswith(" "):
            break  # next top-level key
        item = re.fullmatch(r" +- +(\S+)", line)
        entry = re.fullmatch(r" +([A-Za-z]+):[ ]*(.*)", line)
        if item and block_key is not None:
            found[block_key].append(item.group(1))
        elif entry:
            key, rest = entry.groups()
            if key in found:
                problems.append(f"{key!r} is defined twice")
            block_key = None
            if rest == "":
                found[key] = []
                block_key = key
            elif (flow := re.fullmatch(r"\[([^\]]*)\]", rest)) is not None:
                inner = flow.group(1).strip()
                found[key] = [v.strip() for v in inner.split(",")] if inner else []
            else:
                problems.append(f"{key!r} is not a list: {rest!r}")
        else:
            problems.append(f"cannot read line {line!r}")
    if found != EXPECTED_ARCHITECTURES:
        problems.append(f"supportedArchitectures is {found!r}, expected {EXPECTED_ARCHITECTURES!r}")
    return problems


def lockfile_report(text: str) -> tuple[int, list[str]]:
    """Return (number of entries under `packages:`, problems with their resolutions)."""
    lines = text.split("\n")
    heads = [i for i, line in enumerate(lines) if line.rstrip() == "packages:"]
    if len(heads) != 1:
        return 0, [f"expected one 'packages:' line at column 0, found {len(heads)}"]
    entries: list[tuple[str, list[str]]] = []
    problems: list[str] = []
    for line in lines[heads[0] + 1 :]:
        if line and not line.startswith(" "):
            break  # snapshots: or another top-level key
        head = re.fullmatch(r"  (\S.*):", line)
        if head:
            entries.append((head.group(1), []))
        elif line.strip() and entries:
            entries[-1][1].append(line)
        elif line.strip():
            problems.append(f"unexpected line before the first entry: {line!r}")
    for name, children in entries:
        resolutions = [c for c in children if c.startswith("    resolution:")]
        if len(resolutions) != 1:
            problems.append(f"{name}: {len(resolutions)} resolution lines, expected 1")
            continue
        flow = re.fullmatch(r"    resolution: \{(.*)\}", resolutions[0])
        if flow is None:
            problems.append(f"{name}: resolution is not a one-line {{...}} mapping")
            continue
        fields = {}
        for part in flow.group(1).split(","):
            key, _, value = part.partition(":")
            fields[key.strip()] = value.strip().strip("'\"")
        for key in FORBIDDEN_RESOLUTION_KEYS:
            if key in fields:
                problems.append(f"{name}: resolution has a {key!r} field (tarball, git or directory)")
        integrity = fields.get("integrity", "")
        if re.fullmatch(r"sha512-[A-Za-z0-9+/]+={0,2}", integrity) is None:
            problems.append(f"{name}: integrity {integrity[:20]!r} does not start with sha512-")
    return len(entries), problems


def pin_dir_problems(directory: str) -> tuple[list[str], int]:
    """Run every check on one pin directory; return (problems, lockfile entries)."""
    problems = tree_problems(directory)
    entry_count = 0
    checks = {
        "package.json": package_json_problems,
        "pnpm-workspace.yaml": workspace_problems,
    }
    for name, check in checks.items():
        path = os.path.join(directory, name)
        if is_regular(path):
            problems.extend(f"{name}: {p}" for p in check(read_text(path)))
    lock = os.path.join(directory, "pnpm-lock.yaml")
    if is_regular(lock):
        entry_count, found = lockfile_report(read_text(lock))
        problems.extend(f"pnpm-lock.yaml: {p}" for p in found)
    return problems, entry_count


# ---------------------------------------------------------------------------
# Synthetic data for the negative tests
# ---------------------------------------------------------------------------

INTEGRITY = "sha512-" + "A" * 86 + "=="
GOOD_RESOLUTION = f"    resolution: {{integrity: {INTEGRITY}}}"
GOOD_PACKAGE_JSON = json.dumps({"private": True, "dependencies": {"left-pad": "1.3.0"}})
FLOW_WORKSPACE = "supportedArchitectures:\n  os: [linux]\n  cpu: [arm64]\n  libc: [musl]\n"
BLOCK_WORKSPACE = (
    "supportedArchitectures:\n  os:\n    - linux\n  cpu:\n    - arm64\n  libc:\n    - musl\n"
)


def lock_text(entry_children: list[str | None]) -> str:
    """A small lockfile; each element is the text under one entry (None: nothing)."""
    out = [
        "lockfileVersion: '9.0'", "", "importers:", "", "  .:", "    dependencies:",
        "      left-pad:", "        specifier: 1.3.0", "        version: 1.3.0", "", "packages:", "",
    ]
    for index, children in enumerate(entry_children):
        out.append(f"  left-pad-{index}@1.3.0:")
        if children is not None:
            out.append(children)
        out.append("")
    out += ["snapshots:", "", "  left-pad-0@1.3.0: {}", ""]
    return "\n".join(out)


GOOD_LOCK = lock_text([GOOD_RESOLUTION, GOOD_RESOLUTION])


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class HarnessTests(HermeticTestCase):
    def test_harness_isolates_environment_network_and_downloads(self):
        self.assertTrue(os.environ["HOME"].startswith(self.tmp))
        self.assertTrue(os.environ["AIRLOCK_CACHE"].startswith(self.tmp))
        with self.assertRaises(AssertionError):
            socket.create_connection(("127.0.0.1", 9))
        with self.assertRaises(AssertionError):
            alpine.download(self.tmp, None, "x")


class PinsTests(HermeticTestCase):
    def test_pins_file_follows_the_grammar_and_pins_the_expected_release(self):
        # Requirements 3.1 to 3.6.
        self.assertTrue(is_regular(PINS_PATH), "image/pins/PINS must be a regular file")
        with open(PINS_PATH, "rb") as handle:
            data = handle.read()
        self.assertEqual([], pins_problems(data))
        values = alpine.read_pins(PINS_PATH)  # the shared parser agrees
        self.assertEqual(set(PIN_KEYS), set(values))
        self.assertEqual("v3.24", values["ALPINE_BRANCH"])
        self.assertEqual("alpine-minirootfs-3.24.1-aarch64.tar.gz", values["MINIROOTFS"])
        self.assertEqual("12.8.1", values["PNPM_VERSION"])
        for key, value in values.items():
            self.assertFalse(set(value) & set(SHELL_UNSAFE), f"{key} holds a shell-unsafe character")

    def test_pins_checker_names_each_defect(self):
        good = (
            "# comment\n\nALPINE_BRANCH=v3.24\n"
            "MINIROOTFS=alpine-minirootfs-3.24.1-aarch64.tar.gz\n"
            f"MINIROOTFS_SHA256={'a' * 64}\nPNPM_VERSION=12.8.1\nPNPM_SHA256={'b' * 64}\n"
        )
        self.assertEqual([], pins_problems(good.encode()))  # positive control

        def replace(old, new):
            self.assertIn(old, good)
            return good.replace(old, new).encode()

        cases = {
            "more than": (good + "# " + "x" * PINS_MAX_BYTES + "\n").encode(),
            "carriage return": good.replace("\n", "\r\n").encode(),
            "not terminated": good.rstrip("\n").encode(),
            "not valid UTF-8": good.encode() + b"# \xff\n",
            "unknown key": (good + "EXTRA=1\n").encode(),
            "defined 2 times": (good + "PNPM_VERSION=12.8.2\n").encode(),
            "defined 0 times": replace("PNPM_VERSION=12.8.1\n", ""),
            "not empty, a comment or KEY=VALUE": (good + "no equals sign\n").encode(),
            "ALPINE_BRANCH: does not match": replace("v3.24", "3.24"),
            "release does not match ALPINE_BRANCH": replace("v3.24", "v3.23"),
            "MINIROOTFS: does not match": replace("-aarch64", "-x86_64"),
            "PNPM_VERSION: does not match": replace("12.8.1", "12.8"),
            "not 64 lowercase": replace("a" * 64, "A" * 64),
            "MINIROOTFS_SHA256: not 64": replace("a" * 64, "a" * 63),
        }
        for char in SHELL_UNSAFE:
            cases[f"shell character {char!r}"] = replace("v3.24", f"v3{char}24")
        for label, data in cases.items():
            with self.subTest(label):
                found = pins_problems(data)
                self.assertTrue(found, f"{label}: no problem reported")
                if not label.startswith("shell character"):
                    self.assertProblem(found, label)

    def test_pin_literals_appear_only_in_pins_and_tests(self):
        # Requirement 3.11. The values come from PINS, so a changed pin is followed.
        pins = alpine.read_pins(PINS_PATH)
        self.assertEqual([], literal_problems(IMAGE_DIR, PINS_PATH, pins))

    def test_literal_scan_finds_leaks_and_ignores_exempt_files(self):
        pins = {
            "ALPINE_BRANCH": "v9.9",
            "MINIROOTFS": "alpine-minirootfs-9.9.9-aarch64.tar.gz",
            "MINIROOTFS_SHA256": "a" * 64,
            "PNPM_VERSION": "99.8.7",
            "PNPM_SHA256": "b" * 64,
        }
        image = self.new_dir()
        everything = " ".join(pins.values())
        write_file(os.path.join(image, "pins", "PINS"), everything)  # exempt
        write_file(os.path.join(image, "test_x.py"), everything)  # exempt
        write_file(os.path.join(image, "__pycache__", "x.txt"), everything)  # exempt
        write_file(os.path.join(image, "cache", "dl", "blob"), everything)  # exempt
        write_file(os.path.join(image, "ok.sh"), "version 199.8.7 and 99.8.71 and 99.8.7.1\n")
        self.assertEqual([], literal_problems(image, os.path.join(image, "pins", "PINS"), pins))

        leaks = {
            "a.sh": ("MINIROOTFS", pins["MINIROOTFS"]),
            "b.sh": ("MINIROOTFS_SHA256", pins["MINIROOTFS_SHA256"].upper()),
            "c.sh": ("PNPM_VERSION", "download v99.8.7."),
            "d.py": ("PNPM_VERSION", "(99.8.7)"),
            "e.txt": ("PNPM_SHA256", pins["PNPM_SHA256"]),
            os.path.join("sub", "f.cfg"): ("PNPM_SHA256", pins["PNPM_SHA256"]),
        }
        for name, (_, text) in leaks.items():
            write_file(os.path.join(image, name), text)
        found = literal_problems(image, os.path.join(image, "pins", "PINS"), pins)
        for name, (key, _) in leaks.items():
            self.assertProblem(found, f"{name}: holds the {key} literal")
        self.assertEqual(len(leaks), len(found), found)


class KeyDirTests(HermeticTestCase):
    def real_keys(self) -> list[str]:
        names = sorted(os.listdir(KEY_DIR))
        self.assertTrue(names, "image/pins/alpine-keys holds no key")
        return names

    def test_key_dir_holds_only_valid_rsa_public_keys(self):
        # Requirements 4.2 to 4.5.
        self.real_keys()
        self.assertEqual([], key_dir_problems(KEY_DIR))

    def test_key_name_rules(self):
        good = ["alpine-devel@lists.alpinelinux.org-58199dcc.rsa.pub", "a.pub", "x" * 251 + ".pub"]
        bad = [
            "x" * 252 + ".pub",  # 256 bytes
            "k.pem", "k.pub.bak", "k", ".hidden.pub", "a b.pub", "a/b.pub", "..pub", "k.pub\n",
        ]
        for name in good:
            with self.subTest(good=name[:30]):
                self.assertEqual([], key_name_problems(name))
        for name in bad:
            with self.subTest(bad=name[:30]):
                self.assertTrue(key_name_problems(name))

    def test_key_dir_checker_names_each_defect(self):
        real = os.path.join(KEY_DIR, self.real_keys()[0])
        good_text = read_text(real)
        keys = self.new_dir()
        write_file(os.path.join(keys, "good.pub"), good_text)
        self.assertEqual([], key_dir_problems(keys))  # positive control

        weak_private = os.path.join(self.new_dir(), "weak.pem")
        weak_public = os.path.join(self.new_dir(), "weak.pub")
        self.assertEqual(0, run_openssl("genrsa", "-out", weak_private, "1024").returncode)
        self.assertEqual(0, run_openssl("rsa", "-pubout", "-in", weak_private, "-out", weak_public).returncode)

        private_text = good_text + f"-----BEGIN {PRIVATE_MARK}-----\n"
        cases = {
            "empty directory": ({}, "holds no key file"),
            "wrong extension": ({"good.pem": good_text}, "name does not match"),
            "subdirectory": ({"sub/inner.pub": good_text}, "sub: not a regular file"),
            "two blocks": ({"two.pub": good_text + good_text}, "exactly one"),
            "text outside block": ({"out.pub": "note\n" + good_text}, "does not start with BEGIN"),
            "not a key": ({"junk.pub": "junk\n"}, "exactly one"),
            "bad base64": ({"b64.pub": f"{PEM_BEGIN}\n!!!!\n{PEM_END}\n"}, "not base64"),
            "private key text": ({"priv.pub": private_text}, f"holds the text {PRIVATE_MARK!r}"),
            "key under 2048 bits": ({"weak.pub": read_text(weak_public)}, "fewer than 2048"),
            "openssl rejects": ({"bad.pub": f"{PEM_BEGIN}\nAAAA\n{PEM_END}\n"}, "openssl rsa -pubin exited"),
        }
        for label, (files, fragment) in cases.items():
            with self.subTest(label):
                directory = self.new_dir()
                for name, text in files.items():
                    write_file(os.path.join(directory, name), text)
                self.assertProblem(key_dir_problems(directory), fragment)

        link_dir = self.new_dir()
        os.symlink(real, os.path.join(link_dir, "link.pub"))
        self.assertProblem(key_dir_problems(link_dir), "link.pub: not a regular file")
        dangling = self.new_dir()
        os.symlink(os.path.join(dangling, "nowhere"), os.path.join(dangling, "dangling.pub"))
        self.assertProblem(key_dir_problems(dangling), "dangling.pub: not a regular file")
        linked_dir = os.path.join(self.new_dir(), "keys-link")
        os.symlink(keys, linked_dir)
        self.assertProblem(key_dir_problems(linked_dir), "not a real directory")


class PinDirTests(HermeticTestCase):
    def make_pin_dir(self, overrides: dict[str, str | None] | None = None) -> str:
        """A valid pin directory; `overrides` replaces, adds or (None) removes files."""
        files: dict[str, str | None] = {
            "package.json": GOOD_PACKAGE_JSON,
            "pnpm-workspace.yaml": FLOW_WORKSPACE,
            "pnpm-lock.yaml": GOOD_LOCK,
        }
        files.update(overrides or {})
        directory = self.new_dir()
        for name, text in files.items():
            if text is not None:
                write_file(os.path.join(directory, name), text)
        return directory

    def test_pin_dirs_hold_exactly_the_three_files(self):
        # Requirements 5.1 and 20.1.
        for label, directory in PIN_DIRS.items():
            with self.subTest(label):
                self.assertEqual([], tree_problems(directory))
                self.assertEqual(sorted(PIN_FILES), sorted(os.listdir(directory)))

    def test_package_json_files_follow_the_rules(self):
        # Requirements 5.2 and 20.2.
        for label, directory in PIN_DIRS.items():
            with self.subTest(label):
                text = read_text(os.path.join(directory, "package.json"))
                self.assertEqual([], package_json_problems(text))
                self.assertTrue(json.loads(text)["dependencies"])

    def test_workspace_files_pin_linux_arm64_musl(self):
        # Requirements 5.3 and 20.3.
        for label, directory in PIN_DIRS.items():
            with self.subTest(label):
                text = read_text(os.path.join(directory, "pnpm-workspace.yaml"))
                self.assertEqual([], workspace_problems(text))

    def test_lockfiles_use_registry_resolutions_with_sha512_integrity(self):
        # Requirements 5.5 and 20.4 (the entry count is checked below).
        for label, directory in PIN_DIRS.items():
            with self.subTest(label):
                count, problems = lockfile_report(read_text(os.path.join(directory, "pnpm-lock.yaml")))
                self.assertEqual([], problems)
                self.assertGreaterEqual(count, 1, "lockfile has no package entry")

    def test_bench_lockfile_has_about_490_entries(self):
        # Requirement 20.4.
        count, _ = lockfile_report(read_text(os.path.join(BENCH_DIR, "pnpm-lock.yaml")))
        self.assertGreaterEqual(count, BENCH_ENTRIES_MIN)
        self.assertLessEqual(count, BENCH_ENTRIES_MAX)

    def test_pin_dir_checker_accepts_valid_data_in_both_workspace_forms(self):
        for workspace in (FLOW_WORKSPACE, BLOCK_WORKSPACE):
            with self.subTest(workspace.splitlines()[1]):
                directory = self.make_pin_dir({"pnpm-workspace.yaml": workspace})
                self.assertEqual(([], 2), pin_dir_problems(directory))

    def test_pin_dir_checker_names_each_defect(self):
        def package(**changes):
            document = {"private": True, "dependencies": {"left-pad": "1.3.0"}}
            document.update(changes)
            return json.dumps(document)

        def workspace(os_="[linux]", cpu="[arm64]", libc="[musl]"):
            return f"supportedArchitectures:\n  os: {os_}\n  cpu: {cpu}\n  libc: {libc}\n"

        def sha1(text):
            return text.replace("sha512-", "sha1-")

        def lock(*children):
            return {"pnpm-lock.yaml": lock_text(list(children))}

        res = GOOD_RESOLUTION
        git = "    resolution: {type: git, repo: https://example.test/a.git, commit: abc}"
        tarball = f"    resolution: {{tarball: https://example.test/a.tgz, integrity: {INTEGRITY}}}"
        # (text one problem must contain, files that replace the valid ones)
        cases = [
            ("unexpected entry", {"node_modules/x/y": "x"}),
            ("missing file", {"pnpm-lock.yaml": None}),
            ("not valid JSON", {"package.json": "{"}),
            ("duplicate key", {"package.json": '{"private": true, "private": true}'}),
            ("top level is not an object", {"package.json": "[]"}),
            ('"private" is not true', {"package.json": package(private=False)}),
            ('"dependencies" is missing or empty', {"package.json": json.dumps({"private": True})}),
            ('"dependencies" is missing or empty', {"package.json": package(dependencies={})}),
            ("'^1.0.0', not an exact version", {"package.json": package(dependencies={"a": "^1.0.0"})}),
            ("'1.0', not an exact version", {"package.json": package(dependencies={"a": "1.0"})}),
            ("devDependencies: 'a' is 'latest'", {"package.json": package(devDependencies={"a": "latest"})}),
            ("has a 'scripts' key", {"package.json": package(scripts={"x": "y"})}),
            ("has a 'packageManager' key", {"package.json": package(packageManager="pnpm@12.8.1")}),
            ("has a 'devEngines' key", {"package.json": package(devEngines={})}),
            ("expected one 'supportedArchitectures:'", {"pnpm-workspace.yaml": "packages: []\n"}),
            ("'glibc'", {"pnpm-workspace.yaml": workspace(libc="[glibc]")}),
            ("'darwin'", {"pnpm-workspace.yaml": workspace(os_="[linux, darwin]")}),
            ("'cpu': []", {"pnpm-workspace.yaml": workspace(cpu="[]")}),
            ("'os' is defined twice", {"pnpm-workspace.yaml": FLOW_WORKSPACE + "  os: [linux]\n"}),
            ("'os' is not a list", {"pnpm-workspace.yaml": workspace(os_="linux")}),
            ("expected one 'packages:'", {"pnpm-lock.yaml": "lockfileVersion: '9.0'\n"}),
            ("0 resolution lines", lock(res, None)),
            ("2 resolution lines", lock(res + "\n" + res)),
            ("one-line {...} mapping", lock("    resolution:\n      integrity: " + INTEGRITY)),
            ("does not start with sha512-", lock(res.replace("sha512-", "sha1-"))),
            ("does not start with sha512-", lock("    resolution: {}")),
            ("has a 'tarball' field", lock(tarball)),
            ("has a 'type' field", lock(git)),
            ("has a 'directory' field", lock("    resolution: {directory: ../a, type: directory}")),
        ]
        for fragment, overrides in cases:
            with self.subTest(fragment):
                problems, _ = pin_dir_problems(self.make_pin_dir(overrides))
                self.assertProblem(problems, fragment)

        for name in PIN_FILES:  # a symlink instead of a regular file
            with self.subTest(f"symlink {name}"):
                directory = self.make_pin_dir()
                os.unlink(os.path.join(directory, name))
                os.symlink(os.path.join(self.tmp, "elsewhere"), os.path.join(directory, name))
                self.assertProblem(pin_dir_problems(directory)[0], f"{name}: not a regular file")


# ===========================================================================
# 2. Script and test lints (requirements 1.1, 2.1 to 2.9, 21.17, 22.2, 22.6)
# ===========================================================================
#
# Like the pin checks above, each lint is a function that returns a list of problems, run on the real files
# (it must return nothing) and on synthetic broken text (it must name the defect).

PIPELINE_FILES = (
    "image/alpine.py", "image/fetch-kernel.py", "image/build-initramfs.sh", "image/build-rootfs.py",
    "image/fetch-pnpm.sh", "image/stage-agent.sh", "image/stage-opencode.sh", "image/bench.sh",
    "image/test_alpine.py", "image/test_build_rootfs.py", "image/pins/PINS",
    "image/pins/agent/package.json", "image/pins/agent/pnpm-workspace.yaml", "image/pins/agent/pnpm-lock.yaml",
    "image/pins/opencode/package.json", "image/pins/opencode/pnpm-workspace.yaml",
    "image/pins/opencode/pnpm-lock.yaml", "testdata/bench/package.json", "testdata/bench/pnpm-workspace.yaml",
    "testdata/bench/pnpm-lock.yaml",
)
SHELL_SCRIPTS = (
    "build-initramfs.sh", "fetch-pnpm.sh", "stage-agent.sh", "stage-opencode.sh", "bench.sh",
)
PYTHON_SCRIPTS = ("alpine.py", "fetch-kernel.py", "build-rootfs.py")
# The scripts that may cause network access (requirement 2.9).
NETWORK_SCRIPTS = ("alpine.py", "fetch-pnpm.sh", "stage-agent.sh", "stage-opencode.sh", "bench.sh")
FORBIDDEN_PROGRAMS = (
    "docker", "podman", "nerdctl", "limactl", "colima", "qemu-system-aarch64", "chroot", "sudo", "su", "apk", "npm", "npx",
)
SKIP_TOKENS = ("unittest.skip", "skipIf", "skipUnless", "skipTest", "expectedFailure")
STDLIB = frozenset(sys.stdlib_module_names)

# Programs a shell script must not call by bare name after it set PATH (requirement 2.6): the Absolute_Programs, the
# programs the scripts really use, and the usual others. Builtins (printf, cd, pwd, test, read, ...) are fine.
BARE_PROGRAMS = (
    "curl", "openssl", "tar", "cpio", "gzip", "gunzip", "find", "sort", "mktemp", "mkdir", "cp", "chmod", "rm", "mv",
    "cmp", "ls", "cat", "sed", "awk", "grep", "head", "tail", "wc", "date", "dd", "ln", "touch", "od", "tr", "basename",
    "dirname", "readlink", "stat", "env", "install", "sleep", "xargs", "cut", "uniq", "id", "uname", "pnpm", "python3",
    "python", "mke2fs", "git", "diff", "true", "false", "sh", "bash", "rmdir", "mkfifo", "tee", "wget", "ssh",
)
SHELL_BANNED_SUBSTRINGS = ("[[", "<(", ">(", "pipefail", "echo -e", "$'")
COMMAND_START = r"(?:^|[;&|({`]|\$\(|\bthen\b|\bdo\b|\belse\b|\bif\b|\belif\b|\bwhile\b|\buntil\b|!)\s*"


def shell_code_lines(text: str) -> list[tuple[int, str]]:
    """The lines of a shell script without whole-line comments and without trailing ` # ...` comments."""
    lines = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append((number, re.sub(r"\s#\s.*$", "", line)))
    return lines


def without_quoted_text(line: str) -> str:
    """The line with every quoted string replaced by Q, so that message text is not mistaken for a command."""
    return re.sub(r"\"(?:[^\"\\]|\\.)*\"|'[^']*'", "Q", line)


def shell_problems(name: str, text: str) -> list[str]:
    """Requirements 2.2, 2.3, 2.5, 2.6, 2.7 and 2.8 for one Shell_Script."""
    problems = []
    lines = text.splitlines()
    if not lines or lines[0] != "#!/bin/sh":
        problems.append(f"{name}: the first line is not #!/bin/sh")
    code = shell_code_lines(text)
    for number, original in code:
        for token in SHELL_BANNED_SUBSTRINGS:
            if token in original:
                problems.append(f"{name}:{number}: contains {token!r}")
        line = without_quoted_text(original)
        for word in ("declare", "source", "function"):
            if re.search(COMMAND_START + word + r"\s", line):
                problems.append(f"{name}:{number}: uses the command {word!r}")
        if re.search(r"\[\s[^\]]*==", original):
            problems.append(f"{name}:{number}: uses == inside [")
        if re.search(COMMAND_START + r"\.\s", line):
            problems.append(f"{name}:{number}: sources a file with '.'")
        if re.search(COMMAND_START + r"eval\s", line):
            problems.append(f"{name}:{number}: uses eval")
        for program in FORBIDDEN_PROGRAMS:
            if re.search(COMMAND_START + re.escape(program) + r"(?:\s|$|;)", line):
                problems.append(f"{name}:{number}: runs the forbidden program {program!r}")
    # PATH is set to the System_Path once, after pnpm and python3 were resolved, and later programs have absolute paths.
    path_lines = [number for number, line in code if re.match(r"\s*PATH=" + re.escape(SYSTEM_PATH) + r"\s*$", line)]
    if len(path_lines) != 1:
        problems.append(f"{name}: PATH is set to the System_Path {len(path_lines)} times, expected once")
        return problems
    path_line = path_lines[0]
    for program in ("pnpm", "python3"):
        resolving = [number for number, line in code if re.search(r"command -v " + program + r"\b", line)]
        uses = [number for number, line in code if re.search(r"\$\{?" + program.upper() + r"\b", line)]
        if uses and not resolving:
            problems.append(f"{name}: {program} is run but never resolved with command -v")
        if any(number > path_line for number in resolving):
            problems.append(f"{name}: {program} is resolved after PATH was set")
    for number, original in code:
        if number <= path_line:
            continue
        line = without_quoted_text(original)
        for program in BARE_PROGRAMS:
            if re.search(COMMAND_START + re.escape(program) + r"(?:\s|$|;|\))", line):
                problems.append(f"{name}:{number}: runs {program!r} by its bare name after PATH was set")
    return problems


def _module_constants(tree: ast.Module) -> dict[str, str]:
    constants = {}
    for node in tree.body:
        if (
            isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
        ):
            constants[node.targets[0].id] = node.value.value
    return constants


def _absolute_program(node: ast.AST, tree: ast.Module, constants: dict[str, str], depth: int = 0) -> bool:
    """True when `node` is an argv whose first element is a string literal (or module constant) starting with `/`."""
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        first = node.elts[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return first.value.startswith("/")
        if isinstance(first, ast.Name):
            return constants.get(first.id, "").startswith("/")
        return False
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and depth == 0:
        for function in tree.body:
            if isinstance(function, ast.FunctionDef) and function.name == node.func.id:
                returns = [item for item in ast.walk(function) if isinstance(item, ast.Return) and item.value]
                return bool(returns) and all(_absolute_program(item.value, tree, constants, 1) for item in returns)
    return False


SPAWN_FUNCTIONS = {
    ("subprocess", name) for name in ("run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput")
} | {("os", name) for name in (
    "system", "popen", "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe",
    "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe",
)}
NETWORK_MODULES = frozenset({
    "socket", "ssl", "http", "urllib", "ftplib", "smtplib", "telnetlib", "imaplib", "poplib", "nntplib", "xmlrpc",
    "socketserver", "asyncio", "selectors",
})


def _imported_modules(tree: ast.Module) -> list[tuple[int, str]]:
    modules = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.extend((node.lineno, alias.name.split(".")[0]) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            modules.append((node.lineno, "." * node.level + (node.module or "").split(".")[0]))
    return modules


def python_import_problems(name: str, text: str) -> list[str]:
    """Requirement 2.1: only `sys.stdlib_module_names` and `alpine` are imported."""
    problems = []
    for line, module in _imported_modules(ast.parse(text)):
        if module not in STDLIB and module != "alpine":
            problems.append(f"{name}:{line}: imports {module!r}, which is not standard library or alpine")
    return problems


def python_script_problems(name: str, text: str) -> list[str]:
    """Requirements 2.3, 2.4, 2.7 and 2.8 for one non-test Python script (plus the import rule)."""
    problems = python_import_problems(name, text)
    tree = ast.parse(text)
    constants = _module_constants(tree)
    skipped = set()  # the Default_Package_List holds the package name npm as data
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "DEFAULT_PACKAGE_LIST" for target in node.targets
        ):
            skipped.update(id(item) for item in ast.walk(node))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in ("eval", "exec", "compile", "__import__"):
                problems.append(f"{name}:{node.lineno}: calls {func.id}")
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                owner = (func.value.id, func.attr)
                if owner in SPAWN_FUNCTIONS:
                    if owner[0] == "os" or owner[1] in ("getoutput", "getstatusoutput"):
                        problems.append(f"{name}:{node.lineno}: calls {owner[0]}.{owner[1]}")
                    elif not node.args or not _absolute_program(node.args[0], tree, constants):
                        problems.append(f"{name}:{node.lineno}: spawns a program that is not an absolute literal")
                if func.value.id == "pickle":
                    problems.append(f"{name}:{node.lineno}: uses pickle")
            for keyword in node.keywords:
                if keyword.arg == "shell":
                    problems.append(f"{name}:{node.lineno}: passes shell=")
        if isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) >= 2:
            values = [item.value for item in node.elts[:2] if isinstance(item, ast.Constant)]
            if len(values) == 2 and values[0] in ("sh", "/bin/sh", "bash", "/bin/bash", "zsh") and values[1] == "-c":
                problems.append(f"{name}:{node.lineno}: runs sh -c")
        if (
            isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skipped
            and node.value.rsplit("/", 1)[-1] in FORBIDDEN_PROGRAMS
        ):
            problems.append(f"{name}:{node.lineno}: names the forbidden program {node.value.rsplit('/', 1)[-1]!r}")
    for line, module in _imported_modules(tree):
        if module == "pickle":
            problems.append(f"{name}:{line}: imports pickle")
    return problems


def network_problems(name: str, text: str) -> list[str]:
    """Requirement 2.9: a script that is not on the network list names no network facility."""
    problems = []
    if name.endswith(".py"):
        tree = ast.parse(text)
        for line, module in _imported_modules(tree):
            if module in NETWORK_MODULES:
                problems.append(f"{name}:{line}: imports the network module {module!r}")
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if re.search(r"https?://|ftp://", node.value) or node.value.strip().rsplit("/", 1)[-1] in ("curl", "wget"):
                    problems.append(f"{name}:{node.lineno}: names a network address or program")
    else:
        for number, line in shell_code_lines(text):
            if re.search(r"https?://|ftp://|" + COMMAND_START + r"(?:curl|wget|ssh|scp|nc|pnpm|git)\b|\$PNPM|/usr/bin/curl", line):
                problems.append(f"{name}:{number}: names a network address or program")
    return problems


def skip_problems(name: str, text: str) -> list[str]:
    return [f"{name}: contains {token!r}" for token in SKIP_TOKENS if token in text]


def image_path(*parts: str) -> str:
    return os.path.join(IMAGE_DIR, *parts)


def real_scripts() -> dict[str, str]:
    return {name: read_text(image_path(name)) for name in SHELL_SCRIPTS + PYTHON_SCRIPTS}


def test_files() -> list[str]:
    return sorted(name for name in os.listdir(IMAGE_DIR) if name.startswith("test_") and name.endswith(".py"))


class PipelineFilesTests(HermeticTestCase):
    def test_every_deliverable_of_requirement_1_exists_as_a_regular_file(self):
        for relative in PIPELINE_FILES:
            with self.subTest(relative):
                self.assertTrue(is_regular(os.path.join(REPO_ROOT, relative)), relative)
        keys = [name for name in os.listdir(KEY_DIR) if name.endswith(".pub")]
        self.assertTrue(keys, "image/pins/alpine-keys/ holds no .pub file")

    def test_gitignore_holds_the_generated_file_patterns(self):
        lines = read_text(os.path.join(REPO_ROOT, ".gitignore")).splitlines()
        self.assertIn("image/cache/", lines)
        self.assertIn("*.img", lines)

    def test_script_lists_cover_every_script_below_image(self):
        found = sorted(
            name for name in os.listdir(IMAGE_DIR)
            if (name.endswith(".sh") or name.endswith(".py")) and not name.startswith("test_")
        )
        self.assertEqual(found, sorted(SHELL_SCRIPTS + PYTHON_SCRIPTS))


class ShellLintTests(HermeticTestCase):
    GOOD = (
        "#!/bin/sh\n"
        "set -eu\n"
        "PNPM=$(command -v pnpm) || PNPM=\n"
        "PATH=/usr/bin:/bin:/usr/sbin:/sbin\n"
        "export PATH\n"
        "if [ -n \"$PNPM\" ]; then\n"
        "    /bin/rm -rf \"$1\"\n"
        "    \"$PNPM\" install\n"
        "fi\n"
        "printf 'rm is only text here\\n'\n"
    )

    def test_shell_scripts_follow_the_conventions(self):
        for name in SHELL_SCRIPTS:
            with self.subTest(name):
                self.assertEqual(shell_problems(name, read_text(image_path(name))), [])

    def test_shell_scripts_pass_sh_n(self):
        for name in SHELL_SCRIPTS:
            with self.subTest(name):
                done = subprocess.run(
                    ["/bin/sh", "-n", image_path(name)], stdin=subprocess.DEVNULL, capture_output=True, check=False
                )
                self.assertEqual((done.returncode, done.stderr), (0, b""))

    def test_shell_lint_accepts_a_conforming_script(self):
        self.assertEqual(shell_problems("good.sh", self.GOOD), [])

    def test_shell_lint_names_each_defect(self):
        def with_after_path(line):
            return self.GOOD.replace("export PATH\n", "export PATH\n" + line + "\n")

        cases = [
            ("first line", self.GOOD.replace("#!/bin/sh", "#!/bin/bash")),
            ("first line", self.GOOD.replace("#!/bin/sh\n", "")),
            ("'[['", with_after_path("[[ -n x ]]")),
            ("'<('", with_after_path("/usr/bin/cmp <(true) x")),
            ("'>('", with_after_path("/usr/bin/cmp x >(true)")),
            ("'pipefail'", with_after_path("set -o pipefail")),
            ("'declare'", with_after_path("declare x=1")),
            ("'source'", with_after_path("source ./x")),
            ("'function'", with_after_path("function f { :; }")),
            ("'echo -e'", with_after_path("echo -e x")),
            ("\"$'\"", with_after_path("x=$'a'")),
            ("== inside [", with_after_path("[ \"$1\" == x ]")),
            ("sources a file", with_after_path(". ./x")),
            ("eval", with_after_path("eval \"$1\"")),
            ("forbidden program 'npm'", with_after_path("npm install")),
            ("forbidden program 'docker'", with_after_path("true | docker run x")),
            ("forbidden program 'sudo'", with_after_path("if sudo x; then :; fi")),
            ("'rm' by its bare name", with_after_path("rm -rf x")),
            ("'curl' by its bare name", with_after_path("x=$(curl -s y)")),
            ("'tar' by its bare name", with_after_path("/bin/ls | tar x")),
            ("'python3' by its bare name", with_after_path("python3 -B x")),
            ("PATH is set to the System_Path 0 times", self.GOOD.replace("PATH=/usr/bin:/bin:/usr/sbin:/sbin\n", "")),
            ("PATH is set to the System_Path 2 times", self.GOOD + "PATH=/usr/bin:/bin:/usr/sbin:/sbin\n"),
            ("pnpm is resolved after PATH", self.GOOD.replace("PNPM=$(command -v pnpm) || PNPM=\n", "")
             + "PNPM2=$(command -v pnpm)\n"),
            ("never resolved", self.GOOD.replace("PNPM=$(command -v pnpm) || PNPM=\n", "")),
        ]
        for fragment, text in cases:
            with self.subTest(fragment + " / " + text[-30:].strip()):
                self.assertProblem(shell_problems("bad.sh", text), fragment)

    def test_shell_lint_ignores_comments_and_message_text(self):
        text = self.GOOD + "# source rm curl npm [[ here\nprintf 'source npm curl\\n'\nx=1 # sudo\n"
        self.assertEqual(shell_problems("good.sh", text), [])


class PythonLintTests(HermeticTestCase):
    GOOD = (
        "import os\nimport subprocess\nimport alpine\n\n"
        'TOOL = "/usr/bin/tool"\n'
        'DEFAULT_PACKAGE_LIST = ("busybox", "npm")\n\n'
        "def argv(x):\n    return [TOOL, x]\n\n"
        "def run():\n"
        '    subprocess.run(["/bin/sh", "x"], check=False)\n'
        "    subprocess.run([TOOL, 'y'])\n"
        "    subprocess.run(argv('z'))\n"
    )

    def test_python_scripts_follow_the_conventions(self):
        for name in PYTHON_SCRIPTS:
            with self.subTest(name):
                self.assertEqual(python_script_problems(name, read_text(image_path(name))), [])

    def test_python_scripts_and_tests_import_only_the_standard_library_and_alpine(self):
        for name in PYTHON_SCRIPTS + tuple(test_files()):
            with self.subTest(name):
                self.assertEqual(python_import_problems(name, read_text(image_path(name))), [])
        self.assertGreaterEqual(len(test_files()), 8)

    def test_python_lint_accepts_a_conforming_script(self):
        self.assertEqual(python_script_problems("good.py", self.GOOD), [])

    def test_python_lint_names_each_defect(self):
        def body(line):
            return self.GOOD + "    " + line + "\n"

        cases = [
            ("imports 'requests'", "import requests\n" + self.GOOD),
            ("imports 'yaml'", "from yaml import safe_load\n" + self.GOOD),
            ("imports '.'", "from . import x\n" + self.GOOD),
            ("imports pickle", "import pickle\n" + self.GOOD),
            ("calls eval", body("eval('1')")),
            ("calls exec", body("exec(code)")),
            ("calls compile", body("compile(code, 'x', 'exec')")),
            ("shell=", body("subprocess.run(['/bin/ls'], shell=True)")),
            ("calls os.system", body("os.system('ls')")),
            ("calls os.popen", body("os.popen('ls')")),
            ("not an absolute literal", body("subprocess.run(['ls'])")),
            ("not an absolute literal", body("subprocess.run(['/bin/ls', 'x'] if x else ['ls'])")),
            ("not an absolute literal", body("subprocess.run(cmd)")),
            ("not an absolute literal", body("subprocess.run([tool])")),
            ("not an absolute literal", body("subprocess.run(['sh', '-c', 'x'])")),
            ("runs sh -c", body("subprocess.run(['/bin/sh', '-c', x])")),
            ("forbidden program 'docker'", body("subprocess.run(['/usr/bin/docker'])")),
            ("forbidden program 'sudo'", body("x = 'sudo'")),
            ("forbidden program 'npm'", body("x = '/usr/local/bin/npm'")),
        ]
        for fragment, text in cases:
            with self.subTest(fragment + " / " + text.splitlines()[-1].strip()):
                self.assertProblem(python_script_problems("bad.py", text), fragment)

    def test_python_lint_allows_the_package_name_npm_only_inside_the_default_package_list(self):
        self.assertEqual(python_script_problems("good.py", self.GOOD), [])
        outside = self.GOOD + '    x = "npm"\n'
        self.assertProblem(python_script_problems("bad.py", outside), "forbidden program 'npm'")


class NetworkLintTests(HermeticTestCase):
    def test_only_the_network_scripts_name_a_network_facility(self):
        for name, text in real_scripts().items():
            if name in NETWORK_SCRIPTS:
                continue
            with self.subTest(name):
                self.assertEqual(network_problems(name, text), [])

    def test_network_scripts_do_name_one(self):
        for name in NETWORK_SCRIPTS:
            with self.subTest(name):
                self.assertTrue(network_problems(name, read_text(image_path(name))), f"{name} names no network facility")

    def test_network_lint_names_each_facility(self):
        cases = [
            ("x.py", "import socket\n", "network module 'socket'"),
            ("x.py", "from urllib.request import urlopen\n", "network module 'urllib'"),
            ("x.py", "import http.client\n", "network module 'http'"),
            ("x.py", "U = 'https://example.org/x'\n", "network address"),
            ("x.py", "C = '/usr/bin/curl'\n", "network address or program"),
            ("x.sh", "#!/bin/sh\n/usr/bin/curl -s x\n", "network address or program"),
            ("x.sh", "#!/bin/sh\nwget x\n", "network address or program"),
            ("x.sh", "#!/bin/sh\n\"$PNPM\" fetch\n", "network address or program"),
            ("x.sh", "#!/bin/sh\necho https://x\n", "network address or program"),
        ]
        for name, text, fragment in cases:
            with self.subTest(text.strip().splitlines()[-1]):
                self.assertProblem(network_problems(name, text), fragment)


class TestFileLintTests(HermeticTestCase):
    def test_test_files_contain_no_skip_or_expected_failure_marker(self):
        for name in test_files():
            if name == "test_static.py":
                continue  # this file spells the markers out in order to look for them
            with self.subTest(name):
                self.assertEqual(skip_problems(name, read_text(image_path(name))), [])

    def test_this_file_uses_none_of_the_markers_outside_its_own_token_list(self):
        text = read_text(os.path.join(HERE, "test_static.py"))
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in ("skip", "skipIf", "skipUnless", "skipTest", "expectedFailure"):
                self.fail(f"test_static.py:{node.lineno}: uses {node.attr}")
            if isinstance(node, ast.Name) and node.id in ("skip", "skipIf", "skipUnless", "expectedFailure"):
                self.fail(f"test_static.py:{node.lineno}: uses {node.id}")

    def test_skip_lint_names_each_marker(self):
        for token in SKIP_TOKENS:
            with self.subTest(token):
                self.assertProblem(skip_problems("t.py", f"x = 1\n@{token}\ndef f(): pass\n"), token)
        self.assertEqual(skip_problems("t.py", "def test_x(self):\n    pass\n"), [])


if __name__ == "__main__":
    unittest.main()
