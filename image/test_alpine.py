"""Offline tests for image/alpine.py (guest-image spec, tasks 5.2 and later).

The file has these sections:

  1. Harness. Written once here and copied, never imported, into every other
     image/test_*.py file (design decision DD-5). Later tasks append test
     classes for download, index and apk behaviour below the existing ones and
     add entries to SECURITY_RULES at the bottom.
  2. PINS builders: a synthetic, valid PINS text and helpers that break it in
     one controlled way.
  3. Test classes: harness self-tests, core surface, PINS grammar, read_pins,
     cache helpers, stale-path helpers, atomic_replace, import side effects,
     download URLs, curl runs, the fetch_verified cache, names from index
     records, and the check of the SECURITY_RULES register.
  4. SECURITY_RULES, the Security_Rule_Register of this module.

Rules this file follows (requirements 21 and 22):

  - Python standard library plus the sibling module `alpine` only.
  - No network: socket connections raise, and `alpine.download` (when the
    module has it) fails the test. No test is ever skipped; a missing tool is a
    failure that names the tool.
  - Every test that touches files runs inside a Temp_Dir and sets HOME,
    AIRLOCK_STATE, AIRLOCK_HOME and AIRLOCK_CACHE to paths below it.
  - Pin values here are synthetic. The real PINS file is checked elsewhere.
"""

import atexit
import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
import pathlib
import random
import re
import shutil
import signal
import socket
import stat
import string
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import tracemalloc
import types
import unittest
import zlib
from unittest import mock

# Load the `alpine` that sits beside this file, even when the file is run from a
# copy of image/ (the Mutation_Run does that) or from another working directory.
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import alpine  # noqa: E402

# ===========================================================================
# 1. Harness (copy this whole section into every other test file)
# ===========================================================================

OPENSSL = "/usr/bin/openssl"  # the test's own copy; alpine.OPENSSL may be mutated


class NetworkBlockedError(OSError):
    """Raised by the harness in place of a socket connection attempt."""


def read_file(path):
    with open(path, "rb") as handle:
        return handle.read()


def write_file(path, data=b"", mode=None):
    """Write `data` to `path`, creating parent directories. Returns `path`."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)
    if mode is not None:
        os.chmod(path, mode)
    return path


def snapshot_tree(root):
    """Describe every entry below `root` without following a symlink.

    Returns a sorted list of (relative path, kind, permission bits, payload):
    kind is "d", "f", "l" or "?"; payload is the file bytes, the symlink
    target, or None. Equal snapshots mean the tree is unchanged.
    """
    entries = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            info = os.lstat(full)
            if stat.S_ISLNK(info.st_mode):
                entries.append((rel, "l", 0, os.readlink(full)))
            elif stat.S_ISDIR(info.st_mode):
                entries.append((rel, "d", stat.S_IMODE(info.st_mode), None))
            elif stat.S_ISREG(info.st_mode):
                entries.append((rel, "f", stat.S_IMODE(info.st_mode), read_file(full)))
            else:
                entries.append((rel, "?", stat.S_IMODE(info.st_mode), None))
    return sorted(entries)


def _make_removable(path):
    """Give every real directory below `path` owner rwx so cleanup can delete it."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode):
        return
    if info.st_mode & 0o700 != 0o700:
        os.chmod(path, 0o700)
    for name in os.listdir(path):
        _make_removable(os.path.join(path, name))


def run_tool(argv, input=None, cwd=None, timeout=120):
    """Run a host program by its absolute path and return the CompletedProcess.

    A missing tool is a test failure that names the tool, never a skipped test.
    """
    program = argv[0]
    if not (os.path.isfile(program) and os.access(program, os.X_OK)):
        raise AssertionError(f"required tool is missing or not executable: {program}")
    try:
        return subprocess.run(
            argv, input=input, cwd=cwd, capture_output=True, timeout=timeout, check=False
        )
    except FileNotFoundError:
        raise AssertionError(f"required tool is missing: {program}") from None


def make_rsa_keypair(private_path, public_path, bits=2048):
    """Create an RSA key pair with /usr/bin/openssl at run time (requirement 21.1).

    Writes the private key to `private_path` (mode 0600) and the PEM public key
    to `public_path`. Keep the two paths in different directories: a Key_Dir
    must never hold private key material. No key is ever stored in the repo.
    """
    os.makedirs(os.path.dirname(private_path) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(public_path) or ".", exist_ok=True)
    made = run_tool([OPENSSL, "genrsa", "-out", private_path, str(bits)])
    if made.returncode != 0:
        raise AssertionError(f"openssl genrsa failed: {made.stderr.decode('latin-1')}")
    os.chmod(private_path, 0o600)
    exported = run_tool([OPENSSL, "rsa", "-in", private_path, "-pubout", "-out", public_path])
    if exported.returncode != 0:
        raise AssertionError(f"openssl rsa -pubout failed: {exported.stderr.decode('latin-1')}")
    return private_path, public_path


@contextlib.contextmanager
def time_limit(seconds):
    """Fail the test with AssertionError if the block runs longer than `seconds`."""

    def on_alarm(signum, frame):
        raise AssertionError(f"timed out after {seconds} s")

    previous = signal.signal(signal.SIGALRM, on_alarm)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


class HermeticTestCase(unittest.TestCase):
    """Base class: Temp_Dir, confined environment, no network, no real download.

    Attributes after setUp:
      root           real path of the Temp_Dir
      tmp            empty working directory below root (use self.path(...))
      env_paths      the HOME, AIRLOCK_STATE, AIRLOCK_HOME, AIRLOCK_CACHE paths
      network_attempts, download_calls, process_attempts
                     what the guards recorded; all must be empty when the test
                     ends (a guard raises, but code under test may swallow it)
    """

    def setUp(self):
        super().setUp()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="airlock-image-test-")
        self.addCleanup(self._tmpdir.cleanup)
        self.addCleanup(_make_removable, self._tmpdir.name)  # runs first (LIFO)
        self.root = os.path.realpath(self._tmpdir.name)
        self.tmp = os.path.join(self.root, "work")
        os.makedirs(self.tmp)
        self.network_attempts = []
        self.download_calls = []
        self.process_attempts = []
        self._install_env()
        self._install_network_guard()
        self._real_download = self._install_download_guard(alpine)
        self.addCleanup(self._assert_no_forbidden_activity)

    # -- paths and files ----------------------------------------------------

    def path(self, *parts):
        return os.path.join(self.tmp, *parts)

    def make_dir(self, *parts, mode=None):
        path = self.path(*parts)
        os.makedirs(path, exist_ok=True)
        if mode is not None:
            os.chmod(path, mode)
        return path

    # -- patch helpers (compatible with Python 3.8 and later) ----------------

    def patch(self, target, *args, **kwargs):
        patcher = mock.patch(target, *args, **kwargs)
        started = patcher.start()
        self.addCleanup(patcher.stop)
        return started

    def patch_object(self, obj, name, *args, **kwargs):
        patcher = mock.patch.object(obj, name, *args, **kwargs)
        started = patcher.start()
        self.addCleanup(patcher.stop)
        return started

    def patch_dict(self, target, values):
        patcher = mock.patch.dict(target, values)
        patcher.start()
        self.addCleanup(patcher.stop)

    # -- guards --------------------------------------------------------------

    def _install_env(self):
        env_root = os.path.join(self.root, "env")
        self.env_paths = {
            "HOME": os.path.join(env_root, "home"),
            "AIRLOCK_STATE": os.path.join(env_root, "state"),
            "AIRLOCK_HOME": os.path.join(env_root, "airlock-home"),
            "AIRLOCK_CACHE": os.path.join(env_root, "cache"),
        }
        for path in self.env_paths.values():
            os.makedirs(path)
        self.patch_dict(os.environ, self.env_paths)

    def _install_network_guard(self):
        def blocked(*args, **kwargs):
            self.network_attempts.append(repr(args[1:] if args else args))
            raise NetworkBlockedError("the offline suite makes no network access")

        self.patch_object(socket.socket, "connect", blocked)
        self.patch_object(socket.socket, "connect_ex", blocked)
        self.patch_object(socket, "create_connection", blocked)
        self.patch_object(socket, "getaddrinfo", blocked)

    def _install_download_guard(self, module):
        """Replace module.download by a failing stand-in, if the module has it.

        Returns the original function (None when the module has no download
        yet), so the harness works before and after the download code exists.
        """
        original = getattr(module, "download", None)
        if original is None:
            return None

        def refuse(*args, **kwargs):
            self.download_calls.append((args, kwargs))
            raise AssertionError(
                "the offline suite must not call alpine.download; "
                "patch the curl call it makes instead"
            )

        self.patch_object(module, "download", refuse)
        return original

    @contextlib.contextmanager
    def real_download(self):
        """Temporarily restore the real alpine.download (its curl call must be faked)."""
        if self._real_download is None:
            raise AssertionError("alpine.download does not exist; nothing to restore")
        with mock.patch.object(alpine, "download", self._real_download):
            yield

    def forbid_processes(self):
        """Make subprocess.Popen fail (and record the attempt) for the rest of the test."""

        def refuse(*args, **kwargs):
            self.process_attempts.append(repr(args[:1]))
            raise AssertionError("a process was started where none is allowed")

        self.patch("subprocess.Popen", side_effect=refuse)

    def _assert_no_forbidden_activity(self):
        problems = []
        if self.network_attempts:
            problems.append(f"network attempts: {self.network_attempts}")
        if self.download_calls:
            problems.append(f"alpine.download calls: {self.download_calls}")
        if self.process_attempts:
            problems.append(f"forbidden process starts: {self.process_attempts}")
        if problems:
            self.fail("; ".join(problems))

    # -- property helper -----------------------------------------------------

    def _for_all(self, seed, count, make_case, check):
        """Run `check(case)` for `count` cases drawn from random.Random(seed).

        On the first failure raise AssertionError that prints the seed, the case
        index and the failing case, so the run can be reproduced.
        """
        rng = random.Random(seed)
        for index in range(count):
            case = make_case(rng)
            try:
                check(case)
            except Exception as exc:
                raise AssertionError(
                    f"property failed: seed={seed} (0x{seed:x}) case {index} of {count}\n"
                    f"  case: {case!r}\n  {type(exc).__name__}: {exc}"
                ) from exc


# ===========================================================================
# 2. PINS builders
# ===========================================================================

KEYS = ("ALPINE_BRANCH", "MINIROOTFS", "MINIROOTFS_SHA256", "PNPM_VERSION", "PNPM_SHA256")

VALID_PINS = {
    "ALPINE_BRANCH": "v3.99",
    "MINIROOTFS": "alpine-minirootfs-3.99.7-aarch64.tar.gz",
    "MINIROOTFS_SHA256": hashlib.sha256(b"synthetic minirootfs").hexdigest(),
    "PNPM_VERSION": "9.8.7",
    "PNPM_SHA256": hashlib.sha256(b"synthetic pnpm").hexdigest(),
}

# 1-based line number of each entry in layout_lines().
ENTRY_LINE = {
    "ALPINE_BRANCH": 3,
    "MINIROOTFS": 5,
    "MINIROOTFS_SHA256": 6,
    "PNPM_VERSION": 8,
    "PNPM_SHA256": 9,
}

ANY = object()  # "do not check this field" marker for check_bad


def print_pins(values):
    """The Test_Suite's PINS printer: canonical key order, no comments."""
    return "".join(f"{key}={values[key]}\n" for key in KEYS)


def layout_lines(values=None):
    """The synthetic PINS file as a list of lines (nine lines, five entries)."""
    values = dict(VALID_PINS if values is None else values)
    lines = [
        "# synthetic pins for the test suite",
        "",
        f"ALPINE_BRANCH={values['ALPINE_BRANCH']}",
        "# a comment may hold = signs, quotes ' \" and $(commands); it is never parsed",
        f"MINIROOTFS={values['MINIROOTFS']}",
        f"MINIROOTFS_SHA256={values['MINIROOTFS_SHA256']}",
        "",
        f"PNPM_VERSION={values['PNPM_VERSION']}",
        f"PNPM_SHA256={values['PNPM_SHA256']}",
    ]
    for key, number in ENTRY_LINE.items():
        assert lines[number - 1].startswith(key + "="), key
    return lines


def pins_bytes(lines):
    return ("\n".join(lines) + "\n").encode("utf-8")


def with_value(key, value, lines=None):
    """Return the layout lines with the value of `key` replaced."""
    lines = list(layout_lines() if lines is None else lines)
    lines[ENTRY_LINE[key] - 1] = f"{key}={value}"
    return lines


def without_keys(*keys):
    return [
        line
        for line in layout_lines()
        if not any(line.startswith(key + "=") for key in keys)
    ]


# ===========================================================================
# 3. Tests
# ===========================================================================


class HarnessTests(HermeticTestCase):
    """The guards other tests rely on must themselves work."""

    def test_harness_environment_is_confined_to_temp_dir(self):
        for name in ("HOME", "AIRLOCK_STATE", "AIRLOCK_HOME", "AIRLOCK_CACHE"):
            value = os.environ[name]
            self.assertTrue(
                os.path.realpath(value).startswith(self.root + os.sep), f"{name}={value}"
            )
            self.assertTrue(os.path.isdir(value), name)
        self.assertEqual(os.path.expanduser("~"), os.environ["HOME"])
        self.assertEqual(os.listdir(self.tmp), [])

    def test_harness_blocks_every_socket_connection_attempt(self):
        sock = socket.socket()
        self.addCleanup(sock.close)
        with self.assertRaises(NetworkBlockedError):
            socket.create_connection(("127.0.0.1", 9), timeout=1)
        with self.assertRaises(NetworkBlockedError):
            sock.connect(("127.0.0.1", 9))
        with self.assertRaises(NetworkBlockedError):
            sock.connect_ex(("127.0.0.1", 9))
        with self.assertRaises(NetworkBlockedError):
            socket.getaddrinfo("example.invalid", 80)
        self.assertEqual(len(self.network_attempts), 4)
        self.network_attempts.clear()  # these were deliberate

    def test_harness_download_guard_replaces_download_and_records_calls(self):
        calls = []
        stand_in = types.SimpleNamespace(download=lambda *a, **k: calls.append(a))
        original = stand_in.download
        returned = self._install_download_guard(stand_in)
        self.assertIs(returned, original)
        self.assertIsNot(stand_in.download, original)
        with self.assertRaises(AssertionError):
            stand_in.download("anything")
        self.assertEqual(calls, [])
        self.assertEqual(len(self.download_calls), 1)
        self.download_calls.clear()  # deliberate

        without_download = types.SimpleNamespace()
        self.assertIsNone(self._install_download_guard(without_download))
        self.assertFalse(hasattr(without_download, "download"))

    def test_harness_applies_download_guard_to_the_real_module(self):
        if self._real_download is None:
            self.assertFalse(hasattr(alpine, "download"))
            with self.assertRaises(AssertionError):
                with self.real_download():
                    pass
        else:
            self.assertIsNot(alpine.download, self._real_download)
            with self.real_download():
                self.assertIs(alpine.download, self._real_download)
            self.assertIsNot(alpine.download, self._real_download)

    def test_harness_forbid_processes_blocks_and_records(self):
        self.forbid_processes()
        with self.assertRaises(AssertionError):
            subprocess.run(["/usr/bin/true"])
        self.assertEqual(len(self.process_attempts), 1)
        self.process_attempts.clear()  # deliberate

    def test_for_all_draws_the_same_cases_for_the_same_seed(self):
        def collect(seed):
            seen = []
            self._for_all(seed, 25, lambda rng: rng.getrandbits(32), seen.append)
            return seen

        first = collect(0x5EED)
        self.assertEqual(len(first), 25)
        self.assertEqual(first, collect(0x5EED))
        self.assertNotEqual(first, collect(0x5EEE))

    def test_for_all_failure_reports_seed_index_and_case(self):
        def check(case):
            if case >= 3:
                raise ValueError("too big")

        with self.assertRaises(AssertionError) as caught:
            self._for_all(1234, 10, lambda rng: rng.randrange(6), check)
        text = str(caught.exception)
        self.assertIn("seed=1234", text)
        self.assertIn("0x4d2", text)
        self.assertIn("case:", text)
        self.assertIn("ValueError: too big", text)
        self.assertIsInstance(caught.exception.__cause__, ValueError)

    def test_run_tool_missing_tool_fails_with_its_name(self):
        with self.assertRaises(AssertionError) as caught:
            run_tool(["/nonexistent/airlock-test-tool"])
        self.assertIn("/nonexistent/airlock-test-tool", str(caught.exception))

    def test_rsa_keypair_builder_makes_keys_openssl_can_sign_and_verify_with(self):
        private_key, public_key = make_rsa_keypair(
            self.path("private", "signer.key"), self.path("keys", "signer.pub")
        )
        pem = read_file(public_key)
        self.assertTrue(pem.startswith(b"-----BEGIN PUBLIC KEY-----\n"), pem[:40])
        self.assertNotIn(b"PRIVATE", pem)
        self.assertEqual(os.listdir(self.path("keys")), ["signer.pub"])
        shown = run_tool([OPENSSL, "rsa", "-pubin", "-in", public_key, "-noout", "-text"])
        self.assertEqual(shown.returncode, 0, shown.stderr)
        self.assertIn(b"2048 bit", shown.stdout)

        payload = b"synthetic index content"
        signature = self.path("payload.sig")
        signed = run_tool(
            [OPENSSL, "dgst", "-sha1", "-sign", private_key, "-out", signature],
            input=payload,
        )
        self.assertEqual(signed.returncode, 0, signed.stderr)
        verify = [OPENSSL, "dgst", "-sha1", "-verify", public_key, "-signature", signature]
        good = run_tool(verify, input=payload)
        self.assertEqual((good.returncode, good.stdout), (0, b"Verified OK\n"))
        # vacuity check: the same command rejects changed data
        bad = run_tool(verify, input=payload + b"!")
        self.assertNotEqual(bad.returncode, 0)
        self.assertNotIn(b"Verified OK", bad.stdout)


class CoreSurfaceTests(HermeticTestCase):
    """Constants, exceptions and validators of the core."""

    def test_constants_match_the_design(self):
        self.assertEqual(alpine.CURL, "/usr/bin/curl")
        self.assertEqual(alpine.OPENSSL, "/usr/bin/openssl")
        self.assertEqual(alpine.MIRROR_BASE, "https://dl-cdn.alpinelinux.org/alpine")
        self.assertEqual(alpine.DOWNLOAD_CAP, 536_870_912)
        self.assertEqual(alpine.DECOMPRESS_CAP, 536_870_912)
        self.assertEqual((alpine.CONNECT_TIMEOUT, alpine.MAX_TIME), (30, 900))
        self.assertEqual(alpine.NAME_MAX_BYTES, 255)
        self.assertEqual(alpine.PINS_MAX_BYTES, 4096)
        self.assertEqual(tuple(alpine.PIN_KEYS), KEYS)
        self.assertEqual(alpine.GO_MOD_TEXT, "module cache\n")

    def test_exceptions_carry_their_details(self):
        error = alpine.PinsError("boom", line=3, key="PNPM_SHA256")
        self.assertEqual((str(error), error.line, error.key), ("boom", 3, "PNPM_SHA256"))
        bare = alpine.PinsError("bare")
        self.assertEqual((bare.line, bare.key), (None, None))
        for cls in (alpine.PinsError, alpine.VerificationError, alpine.ExtractionError):
            self.assertTrue(issubclass(cls, Exception))
        self.assertFalse(issubclass(alpine.VerificationError, alpine.ExtractionError))
        self.assertFalse(issubclass(alpine.ExtractionError, alpine.VerificationError))
        self.assertFalse(issubclass(alpine.PinsError, alpine.VerificationError))

    def test_is_valid_name_accepts_only_the_name_pattern(self):
        valid = ["a", "A", "0", "linux-virt", "6.18.66-r0", "py3-pip", "libstdc++", "a_b", "x" * 255]
        invalid = [
            "", ".", "..", ".a", "-a", "_a", "+a", "a/b", "a\\b", "a b", "a\n", "\na", "a\x00",
            "\u00e9", "a\u00e9", "a:b", "a=b", "../a", "x" * 256,
        ]
        for text in valid:
            self.assertIs(alpine.is_valid_name(text), True, repr(text))
        for text in invalid:
            self.assertIs(alpine.is_valid_name(text), False, repr(text))
        for not_text in (None, 5, b"abc", ["a"]):
            self.assertIs(alpine.is_valid_name(not_text), False, repr(not_text))

    def test_is_valid_key_name_accepts_only_the_key_name_pattern(self):
        valid = [
            "k.pub",
            "alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub",
            "@k.pub", "_k.pub", "+k.pub", "-k.pub", "A1.pub",
            "x" * 251 + ".pub",
        ]
        invalid = [
            "", "k", "pub", ".pub", ".hidden.pub", "k.pub\n", "k.pub ", "a/b.pub",
            "../k.pub", "/abs/k.pub", "a\\b.pub", "k.pub.txt", "k.PUB", "\u00e9.pub",
            "k\x00.pub", "x" * 252 + ".pub",
        ]
        for text in valid:
            self.assertIs(alpine.is_valid_key_name(text), True, repr(text))
        for text in invalid:
            self.assertIs(alpine.is_valid_key_name(text), False, repr(text))
        for not_text in (None, 5, b"k.pub"):
            self.assertIs(alpine.is_valid_key_name(not_text), False, repr(not_text))


class PinsGrammarTests(HermeticTestCase):
    """parse_pins against requirement 3 criteria 1 to 3, 5 and 6, and 3.8."""

    def setUp(self):
        super().setUp()
        self.forbid_processes()  # parsing must start no process (no download)

    def check_bad(self, data, line, key, source="synthetic.PINS"):
        """Assert parse_pins raises PinsError for `line` and `key`; return the error."""
        if isinstance(data, list):
            data = pins_bytes(data)
        with self.assertRaises(alpine.PinsError) as caught:
            alpine.parse_pins(data, source=source)
        err = caught.exception
        text = str(err)
        if line is ANY:
            self.assertIsInstance(err.line, int, text)
        else:
            self.assertEqual(err.line, line, text)
            self.assertTrue(text.startswith(f"{source}: line {line}"), text)
        if key is ANY:
            self.assertIsNotNone(err.key, text)
        elif key is None:
            self.assertIsNone(err.key, text)
        else:
            self.assertEqual(err.key, key, text)
            self.assertTrue(text.startswith(f"{source}: line {err.line}: {key}: "), text)
        # Untrusted file content only ever appears escaped.
        self.assertTrue(text.isascii() and text.isprintable(), ascii(text))
        return err

    # -- accepted -------------------------------------------------------------

    def test_pins_valid_returns_five_values(self):
        for data in (pins_bytes(layout_lines()), print_pins(VALID_PINS).encode("ascii")):
            result = alpine.parse_pins(data)
            self.assertIsInstance(result, dict)
            self.assertEqual(result, VALID_PINS)
            self.assertEqual(list(result), list(KEYS))

    def test_pins_valid_layout_variants_accepted(self):
        lines = layout_lines()
        entries = [line for line in lines if "=" in line and not line.startswith("#")]
        variants = {
            "no comments or blank lines": entries,
            "entries in reverse order": list(reversed(entries)),
            "blank lines at the end": lines + ["", ""],
            "comment at the end": lines + ["# done"],
            "non-ASCII comment": lines[:3] + ["# caf\u00e9 \u2603 \U0001f600"] + lines[4:],
        }
        for name, variant in variants.items():
            with self.subTest(name):
                self.assertEqual(alpine.parse_pins(pins_bytes(variant)), VALID_PINS)
        # exactly at the size limit
        lines = layout_lines()
        padding = 4096 - len(pins_bytes(lines)) - 2
        exact = pins_bytes(lines + ["#" + "x" * padding])
        self.assertEqual(len(exact), 4096)
        self.assertEqual(alpine.parse_pins(exact), VALID_PINS)

    # -- criterion 1: size, encoding, line ends -------------------------------

    def test_pins_size_limit_rejected(self):
        lines = layout_lines()
        base = len(pins_bytes(lines))
        over = pins_bytes(lines + ["#" + "x" * (4097 - base - 2)])
        self.assertEqual(len(over), 4097)
        err = self.check_bad(over, line=len(lines) + 1, key=None)
        self.assertIn("4096", str(err))
        self.check_bad(b"#" + b"x" * 100_000 + b"\n", line=1, key=None)

    def test_pins_line_ends_rejected(self):
        good = pins_bytes(layout_lines())
        branch = f"ALPINE_BRANCH={VALID_PINS['ALPINE_BRANCH']}\n".encode()
        cases = {
            "CRLF throughout": (good.replace(b"\n", b"\r\n"), 1),
            "CR only throughout": (good.replace(b"\n", b"\r"), 1),
            "CRLF ends line 3": (good.replace(branch, branch[:-1] + b"\r\n"), 3),
            "lone CR in the comment on line 4": (good.replace(b"a comment", b"a\rcomment"), 4),
            "CR in the last line": (good[:-1] + b"\r\n", 9),
            "no final newline": (good[:-1], 9),
            "single entry without newline": (branch[:-1], 1),
            "comment without newline at the end": (good + b"# no newline", 10),
        }
        for name, (data, line) in cases.items():
            with self.subTest(name):
                self.check_bad(data, line=line, key=None)

    def test_pins_encoding_rejected(self):
        good = pins_bytes(layout_lines())
        branch = f"ALPINE_BRANCH={VALID_PINS['ALPINE_BRANCH']}".encode()
        cases = {
            "invalid byte on line 1": (good.replace(b"synthetic", b"synth\xffetic"), 1),
            "invalid sequence on line 4": (good.replace(b"a comment", b"a \xc3( comment"), 4),
            "continuation byte after a value": (good.replace(branch, branch + b"\x80"), 3),
            "overlong slash on line 4": (good.replace(b"a comment", b"a \xc0\xaf comment"), 4),
            "encoded surrogate on line 4": (good.replace(b"a comment", b"a \xed\xa0\x80 comment"), 4),
            "UTF-16 with a byte order mark": (good.decode().encode("utf-16"), ANY),
            "UTF-16 without a byte order mark": (good.decode().encode("utf-16-be"), 1),
            "UTF-8 byte order mark": (b"\xef\xbb\xbf" + good, 1),
        }
        for name, (data, line) in cases.items():
            with self.subTest(name):
                self.check_bad(data, line=line, key=None)

    def test_pins_malformed_lines_rejected(self):
        junk = [
            " # indented comment", "   ", "\t", "garbage", "ALPINE_BRANCH", "\x0b", "\x0c",
            "\u00a0", "\u2028",
        ]
        lines = layout_lines()
        for text in junk:
            with self.subTest(repr(text)):
                variant = lines[:3] + [text] + lines[4:]
                self.check_bad(variant, line=4, key=None)

    # -- criterion 2: the key set ----------------------------------------------

    def test_pins_missing_key_rejected(self):
        for key in KEYS:
            with self.subTest(key):
                lines = without_keys(key)
                self.check_bad(lines, line=len(lines) + 1, key=key)
        lines = without_keys("MINIROOTFS_SHA256", "PNPM_VERSION")
        self.check_bad(lines, line=len(lines) + 1, key="MINIROOTFS_SHA256")
        self.check_bad(b"", line=1, key="ALPINE_BRANCH")
        self.check_bad(b"\n", line=2, key="ALPINE_BRANCH")
        self.check_bad(b"# only a comment\n", line=2, key="ALPINE_BRANCH")

    def test_pins_duplicate_key_rejected(self):
        lines = layout_lines()
        for key in KEYS:
            for value in (VALID_PINS[key], "1.1.1"):
                with self.subTest(key=key, value=value):
                    err = self.check_bad(lines + [f"{key}={value}"], len(lines) + 1, key)
                    self.assertIn(f"line {ENTRY_LINE[key]}", str(err))
        before = ["PNPM_VERSION=1.1.1"] + lines  # every entry moves down one line
        self.check_bad(before, line=ENTRY_LINE["PNPM_VERSION"] + 1, key="PNPM_VERSION")

    def test_pins_unknown_key_rejected(self):
        lines = layout_lines()
        names = [
            "EXTRA", "alpine_branch", "ALPINE_BRANCH ", " ALPINE_BRANCH", "ALPINE_BRANCH2",
            "PNPM", "AL\x00PINE", "\u00c4LPINE", "KEY\u2028X", "A B", "",
        ]
        for name in names:
            with self.subTest(repr(name)):
                with self.assertRaises(alpine.PinsError) as caught:
                    alpine.parse_pins(pins_bytes(lines + [f"{name}=x"]), source="synthetic.PINS")
                err = caught.exception
                text = str(err)
                self.assertEqual(err.line, len(lines) + 1, text)
                self.assertIsNotNone(err.key, text)
                self.assertIn(ascii(name)[1:-1], err.key)  # the escaped name, never raw
                self.assertTrue(text.startswith(f"synthetic.PINS: line {err.line}: "), text)
                self.assertTrue(text.isascii() and text.isprintable(), ascii(text))
        # An unknown key that replaces a real one is reported on its own line,
        # not as the missing real key.
        replaced = list(lines)
        replaced[ENTRY_LINE["ALPINE_BRANCH"] - 1] = "alpine_branch=v3.99"
        err = self.check_bad(replaced, line=ENTRY_LINE["ALPINE_BRANCH"], key=ANY)
        self.assertIn("alpine_branch", err.key)

    def test_pins_first_line_level_break_in_file_order_is_reported(self):
        lines = layout_lines()
        unknown_first = list(lines)
        unknown_first[ENTRY_LINE["ALPINE_BRANCH"] - 1] = "BOGUS=1"
        unknown_first = with_value("MINIROOTFS", "bad value", unknown_first)
        err = self.check_bad(unknown_first, line=ENTRY_LINE["ALPINE_BRANCH"], key=ANY)
        self.assertIn("BOGUS", err.key)
        bad_value_first = with_value("MINIROOTFS", "bad value", lines) + ["EXTRA=1"]
        self.check_bad(bad_value_first, line=ENTRY_LINE["MINIROOTFS"], key="MINIROOTFS")

    def test_pins_exotic_line_separators_in_comments_do_not_shift_line_numbers(self):
        lines = layout_lines()
        comment = "# caf\u00e9 \u2028 \x0b \x0c \x85 \u2029 \x1c \x1d \x1e"
        weird = lines[:3] + [comment] + lines[4:]  # replaces the comment on line 4
        self.assertEqual(alpine.parse_pins(pins_bytes(weird)), VALID_PINS)
        broken = with_value("PNPM_SHA256", "ABC", weird)
        self.check_bad(broken, line=ENTRY_LINE["PNPM_SHA256"], key="PNPM_SHA256")

    # -- criterion 3: value characters ------------------------------------------

    def test_pins_value_characters_rejected(self):
        bad_chars = [
            " ", "\t", "'", '"', "$", "`", ";", "&", "|", "<", ">", "(", ")", "*", "?", "#",
            "\\", "=", "/", ":", ",", "!", "~", "{", "}", "[", "]", "%", "^", "@", "+",
            "\u00e9", "\u2028", "\u00a0", "\x00", "\x0b", "\x1b", "\x7f",
        ]
        for key in KEYS:
            valid = VALID_PINS[key]
            with self.subTest(key=key, value="empty"):
                self.check_bad(with_value(key, ""), line=ENTRY_LINE[key], key=key)
            for char in bad_chars:
                forms = (valid + char, char + valid, valid[:2] + char + valid[2:])
                for value in forms:
                    with self.subTest(key=key, value=value):
                        self.check_bad(with_value(key, value), line=ENTRY_LINE[key], key=key)

    # -- criterion 5: value patterns --------------------------------------------

    def test_pins_pattern_values_rejected(self):
        bad = {
            "ALPINE_BRANCH": [
                "3.24", "v3", "v3.", "v.24", "v3.24.1", "V3.24", "v3x24", "v3_24", "v3-24",
                "v3.24-rc1", "edge", "latest-stable", "vv3.24",
            ],
            "MINIROOTFS": [
                "alpine-minirootfs-3.99.7-x86_64.tar.gz",
                "alpine-minirootfs-3.99.7-aarch64.tar",
                "alpine-minirootfs-3.99.7-aarch64.tgz",
                "alpine-minirootfs-3.99-aarch64.tar.gz",
                "alpine-minirootfs-3.99.7.1-aarch64.tar.gz",
                "alpine-minirootfs-3x99x7-aarch64.tar.gz",
                "alpine-minirootfs-3.99.7-aarch64.tar_gz",
                "alpine-minirootfs-3.99.7-aarch64.tar.gz.sig",
                "alpine-minirootfs-3.99.7-aarch64.tar.gz-",
                "minirootfs-3.99.7-aarch64.tar.gz",
                "alpine-minirootfs--aarch64.tar.gz",
                "alpine-minirootfs-a.b.c-aarch64.tar.gz",
                "ALPINE-MINIROOTFS-3.99.7-AARCH64.TAR.GZ",
            ],
            "PNPM_VERSION": [
                "12.8", "12.8.1.2", "v12.8.1", "12.8.1-beta", "12.8.x", "12x8x1", "latest",
                "1..2", ".1.2.3", "1.2.3.", "12.8.1_1",
            ],
        }
        for key, values in bad.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    self.check_bad(with_value(key, value), line=ENTRY_LINE[key], key=key)

    def test_pins_consistent_branch_and_minirootfs_pairs_accepted(self):
        pairs = [
            ("v3.24", "alpine-minirootfs-3.24.1-aarch64.tar.gz", "12.8.1"),
            ("v3.25", "alpine-minirootfs-3.25.0-aarch64.tar.gz", "0.0.1"),
            ("v10.2", "alpine-minirootfs-10.2.13-aarch64.tar.gz", "100.200.300"),
        ]
        for branch, minirootfs, pnpm_version in pairs:
            with self.subTest(branch=branch):
                lines = with_value("ALPINE_BRANCH", branch)
                lines = with_value("MINIROOTFS", minirootfs, lines)
                lines = with_value("PNPM_VERSION", pnpm_version, lines)
                result = alpine.parse_pins(pins_bytes(lines))
                self.assertEqual(
                    (result["ALPINE_BRANCH"], result["MINIROOTFS"], result["PNPM_VERSION"]),
                    (branch, minirootfs, pnpm_version),
                )

    def test_pins_branch_minirootfs_mismatch_rejected(self):
        pairs = [
            ("v3.99", "alpine-minirootfs-3.98.1-aarch64.tar.gz"),
            ("v3.99", "alpine-minirootfs-3.100.0-aarch64.tar.gz"),
            ("v3.99", "alpine-minirootfs-4.99.7-aarch64.tar.gz"),
            ("v3.99", "alpine-minirootfs-33.99.7-aarch64.tar.gz"),
            ("v3.9", "alpine-minirootfs-3.99.7-aarch64.tar.gz"),
            ("v3.99", "alpine-minirootfs-3.9.7-aarch64.tar.gz"),
            ("v13.99", "alpine-minirootfs-3.99.7-aarch64.tar.gz"),
        ]
        for branch, minirootfs in pairs:
            with self.subTest(branch=branch, minirootfs=minirootfs):
                lines = with_value("MINIROOTFS", minirootfs, with_value("ALPINE_BRANCH", branch))
                self.check_bad(lines, line=ENTRY_LINE["MINIROOTFS"], key="MINIROOTFS")

    # -- criterion 6: hashes ----------------------------------------------------

    def test_pins_hash_values_rejected(self):
        for key in ("MINIROOTFS_SHA256", "PNPM_SHA256"):
            valid = VALID_PINS[key]
            self.assertTrue(any(c in "abcdef" for c in valid), "synthetic hash needs a letter")
            bad = [
                valid[:63], valid + "0", valid.upper(), "g" + valid[1:], valid[:-1] + "G",
                "0x" + valid[:62], "sha256" + valid, "0" * 65, "-" * 64, "." * 64, "_" * 64,
            ]
            for value in bad:
                with self.subTest(key=key, value=value):
                    self.check_bad(with_value(key, value), line=ENTRY_LINE[key], key=key)
            for value in ("0" * 64, "f" * 64, "0123456789abcdef" * 4):
                with self.subTest(key=key, accepted=value):
                    result = alpine.parse_pins(pins_bytes(with_value(key, value)))
                    self.assertEqual(result[key], value)

    # -- requirement 3.8: the error names the line and the key ----------------

    def test_pins_error_names_line_and_key_in_message(self):
        bad_hash = pins_bytes(with_value("PNPM_SHA256", "xyz"))
        with self.assertRaises(alpine.PinsError) as caught:
            alpine.parse_pins(bad_hash)  # default source name
        err = caught.exception
        self.assertEqual((err.line, err.key), (9, "PNPM_SHA256"))
        self.assertTrue(str(err).startswith("PINS: line 9: PNPM_SHA256: "), str(err))

        err = self.check_bad(pins_bytes(layout_lines())[:-1], line=9, key=None, source="my.PINS")
        self.assertTrue(str(err).startswith("my.PINS: line 9: "), str(err))
        self.assertNotIn("PNPM_SHA256", str(err))

        err = self.check_bad(without_keys("PNPM_VERSION"), line=9, key="PNPM_VERSION")
        self.assertIn("PNPM_VERSION", str(err))

    def test_pins_rejection_starts_no_download(self):
        broken = [
            b"", b"\xff", pins_bytes(layout_lines())[:-1], pins_bytes(without_keys("PNPM_SHA256")),
            pins_bytes(with_value("PNPM_SHA256", "xyz")), pins_bytes(layout_lines() + ["X=1"]),
            b"#" * 5000, pins_bytes(with_value("MINIROOTFS", "alpine-minirootfs-1.2.3-aarch64.tar.gz")),
        ]
        for data in broken:
            with self.subTest(data=data[:30]):
                with self.assertRaises(alpine.PinsError):
                    alpine.parse_pins(data)
                bad_file = write_file(self.path("bad.PINS"), data)
                with self.assertRaises(alpine.PinsError):
                    alpine.read_pins(bad_file)
        self.assertEqual(self.download_calls, [])
        self.assertEqual(self.process_attempts, [])
        self.assertEqual(self.network_attempts, [])


class ReadPinsTests(HermeticTestCase):
    def setUp(self):
        super().setUp()
        self.forbid_processes()

    def test_read_pins_valid_file_returns_five_values(self):
        pins_file = write_file(self.path("PINS"), pins_bytes(layout_lines()))
        self.assertEqual(alpine.read_pins(pins_file), VALID_PINS)
        self.assertEqual(alpine.read_pins(pathlib.Path(pins_file)), VALID_PINS)

    def test_read_pins_error_names_path_line_and_key(self):
        pins_file = write_file(self.path("PINS"), pins_bytes(with_value("PNPM_VERSION", "1.2")))
        with self.assertRaises(alpine.PinsError) as caught:
            alpine.read_pins(pins_file)
        err = caught.exception
        self.assertEqual((err.line, err.key), (ENTRY_LINE["PNPM_VERSION"], "PNPM_VERSION"))
        self.assertTrue(str(err).startswith(f"{pins_file}: line 8: PNPM_VERSION: "), str(err))

    def test_read_pins_size_limit_applies_to_the_file(self):
        lines = layout_lines()
        base = len(pins_bytes(lines))
        exact = write_file(self.path("exact.PINS"), pins_bytes(lines + ["#" + "x" * (4096 - base - 2)]))
        self.assertEqual(os.path.getsize(exact), 4096)
        self.assertEqual(alpine.read_pins(exact), VALID_PINS)
        for size in (4097, 2_000_000):
            with self.subTest(size=size):
                big = write_file(
                    self.path(f"big{size}.PINS"),
                    pins_bytes(lines + ["#" + "x" * (size - base - 2)]),
                )
                with self.assertRaises(alpine.PinsError) as caught:
                    alpine.read_pins(big)
                self.assertEqual((caught.exception.line, caught.exception.key), (10, None))
                self.assertIn("4096", str(caught.exception))  # the size error, not a later one

    def test_read_pins_rejects_non_regular_files_without_hanging_or_leaking(self):
        directory = self.make_dir("pins-dir")
        fifo = self.path("pins.fifo")
        os.mkfifo(fifo)

        def open_fds():
            return len(os.listdir("/dev/fd"))

        before = open_fds()
        with time_limit(20):
            for target in (directory, fifo):
                for _ in range(10):
                    with self.assertRaises(alpine.PinsError) as caught:
                        alpine.read_pins(target)
                    self.assertIn(target, str(caught.exception))
                    self.assertIn("regular file", str(caught.exception))
                    self.assertIsNone(caught.exception.line)
        self.assertEqual(open_fds(), before)

    def test_read_pins_missing_file_is_an_oserror_not_a_pins_error(self):
        with self.assertRaises(FileNotFoundError):
            alpine.read_pins(self.path("no-such-PINS"))


class CacheHelperTests(HermeticTestCase):
    GO_MOD = b"module cache\n"

    def test_default_cache_dir_is_beside_the_script_not_cwd_or_path(self):
        script_dir = self.make_dir("project", "image")
        script = write_file(os.path.join(script_dir, "tool.py"))
        elsewhere = self.make_dir("elsewhere")
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(elsewhere)
        self.patch_dict(os.environ, {"PATH": elsewhere})
        expected = os.path.join(script_dir, "cache")
        self.assertEqual(alpine.default_cache_dir(script), expected)
        self.assertFalse(os.path.exists(expected), "default_cache_dir must not create anything")
        # a symlinked script name resolves to the real script's directory
        link_dir = self.make_dir("links")
        os.symlink(script, os.path.join(link_dir, "tool.py"))
        self.assertEqual(alpine.default_cache_dir(os.path.join(link_dir, "tool.py")), expected)
        self.assertEqual(os.listdir(elsewhere), [])

    def test_ensure_cache_creates_dirs_and_exact_go_mod(self):
        cache = self.path("a", "b", "cache")
        alpine.ensure_cache(cache)
        self.assertTrue(os.path.isdir(os.path.join(cache, "dl")))
        go_mod = os.path.join(cache, "go.mod")
        self.assertEqual(read_file(go_mod), self.GO_MOD)
        self.assertEqual(sorted(os.listdir(cache)), ["dl", "go.mod"])
        self.assertTrue(stat.S_ISREG(os.lstat(go_mod).st_mode))

    def test_ensure_cache_go_mod_mode_ignores_the_process_umask(self):
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        cache = self.path("cache")
        alpine.ensure_cache(cache)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(cache, "go.mod")).st_mode), 0o644)

    def test_ensure_cache_keeps_existing_files_and_does_not_rewrite_exact_go_mod(self):
        cache = self.path("cache")
        alpine.ensure_cache(cache)
        write_file(os.path.join(cache, "Image"), b"kernel")
        write_file(os.path.join(cache, "dl", "pkg.apk"), b"apk")
        go_mod = os.path.join(cache, "go.mod")
        before = os.stat(go_mod)
        alpine.ensure_cache(cache)
        after = os.stat(go_mod)
        self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))
        self.assertEqual(read_file(os.path.join(cache, "Image")), b"kernel")
        self.assertEqual(read_file(os.path.join(cache, "dl", "pkg.apk")), b"apk")
        self.assertEqual(sorted(os.listdir(cache)), ["Image", "dl", "go.mod"])

    def test_ensure_cache_replaces_a_wrong_go_mod(self):
        wrong = [
            b"", b"module cache", b"module cache\n\n", b"module cache\r\n", b"module other\n",
            b"module cache\nextra\n", b"\xff", b"x" * 100_000,
            b"module cachX\n",  # same length as the right content
        ]
        for index, content in enumerate(wrong):
            with self.subTest(content=content[:20]):
                cache = self.path(f"cache-{index}")
                os.makedirs(cache)
                write_file(os.path.join(cache, "go.mod"), content)
                alpine.ensure_cache(cache)
                self.assertEqual(read_file(os.path.join(cache, "go.mod")), self.GO_MOD)
                self.assertEqual(sorted(os.listdir(cache)), ["dl", "go.mod"])

    def test_ensure_cache_never_writes_through_a_go_mod_symlink(self):
        outside = write_file(self.path("outside", "victim.txt"), b"keep me\n")
        missing_target = self.path("outside", "does-not-exist")
        for name, target in (("live", outside), ("dangling", missing_target)):
            with self.subTest(name):
                cache = self.make_dir(f"cache-{name}")
                os.symlink(target, os.path.join(cache, "go.mod"))
                alpine.ensure_cache(cache)
                go_mod = os.path.join(cache, "go.mod")
                self.assertFalse(os.path.islink(go_mod))
                self.assertEqual(read_file(go_mod), self.GO_MOD)
        self.assertEqual(read_file(outside), b"keep me\n")
        self.assertFalse(os.path.lexists(missing_target))

    def test_ensure_cache_failure_leaves_no_temporary_file(self):
        cache = self.make_dir("cache")
        os.mkdir(os.path.join(cache, "go.mod"))  # a directory cannot be replaced by a file
        with self.assertRaises(OSError):
            alpine.ensure_cache(cache)
        self.assertEqual(sorted(os.listdir(cache)), ["dl", "go.mod"])
        self.assertTrue(os.path.isdir(os.path.join(cache, "go.mod")))


class StalePathTests(HermeticTestCase):
    """remove_tree and remove_stale (requirement 1.13, 11.8, 18.7, 19.6)."""

    def make_victim(self):
        """A directory outside the tree under test; it must never change."""
        victim = self.make_dir("victim")
        write_file(os.path.join(victim, "keep.txt"), b"keep")
        write_file(os.path.join(victim, "sub", "deep.txt"), b"deep")
        return victim

    def test_remove_tree_removes_files_dirs_and_reports_absence(self):
        base = self.make_dir("base")
        file_path = write_file(os.path.join(base, "f"), b"x")
        tree = os.path.join(base, "tree")
        write_file(os.path.join(tree, "a", "b", "c.txt"), b"c")
        write_file(os.path.join(tree, "top.txt"), b"t")
        os.mkfifo(os.path.join(tree, "pipe"))
        self.assertIs(alpine.remove_tree(file_path), True)
        self.assertIs(alpine.remove_tree(tree), True)
        self.assertEqual(os.listdir(base), [])
        self.assertIs(alpine.remove_tree(tree), False)
        self.assertIs(alpine.remove_tree(os.path.join(base, "no", "parent", "x")), False)

    def test_remove_tree_never_follows_a_symlink(self):
        victim = self.make_victim()
        before = snapshot_tree(victim)
        base = self.make_dir("base")
        tree = os.path.join(base, "tree")
        os.makedirs(os.path.join(tree, "inner"))
        os.symlink(victim, os.path.join(tree, "inner", "to-dir"))
        os.symlink(os.path.join(victim, "keep.txt"), os.path.join(tree, "to-file"))
        os.symlink("loop", os.path.join(tree, "loop"))
        top_link = os.path.join(base, "top-link")
        os.symlink(victim, top_link)
        self.assertIs(alpine.remove_tree(tree), True)
        self.assertIs(alpine.remove_tree(top_link + "/"), True)  # trailing slash too
        self.assertEqual(os.listdir(base), [])
        self.assertEqual(snapshot_tree(victim), before)

    def test_remove_tree_removes_unwritable_and_unreadable_directories(self):
        tree = self.make_dir("tree")
        for name, mode in (("var-empty", 0o555), ("closed", 0o000), ("readonly", 0o500)):
            write_file(os.path.join(tree, name, "inside.txt"), b"x")
            os.makedirs(os.path.join(tree, name, "nested"))
        os.chmod(os.path.join(tree, "var-empty"), 0o555)
        os.chmod(os.path.join(tree, "readonly"), 0o500)
        os.chmod(os.path.join(tree, "closed"), 0o000)
        os.chmod(tree, 0o555)
        self.assertIs(alpine.remove_tree(tree), True)
        self.assertFalse(os.path.lexists(tree))

    def test_remove_tree_refuses_paths_without_a_final_name(self):
        keep = self.make_dir("keep")
        write_file(os.path.join(keep, "f"), b"x")
        before = snapshot_tree(self.tmp)
        # If the refusal ever regressed, these paths name the cwd, the parent of
        # the cwd or the file system root. Make every deletion primitive fail first.
        for name in ("unlink", "remove", "rmdir", "chmod", "fchmod"):
            self.patch(f"os.{name}", side_effect=AssertionError(f"os.{name} must not run"))
        for bad in ("", ".", "..", "/", "//", "./", "keep/..", "keep/.", self.tmp + "/keep/.."):
            with self.subTest(path=bad):
                with self.assertRaises(ValueError):
                    alpine.remove_tree(bad)
        self.assertEqual(snapshot_tree(self.tmp), before)

    def test_remove_stale_accepts_only_new_old_and_part(self):
        base = self.make_dir("base")
        for suffix in (".new", ".old", ".part"):
            with self.subTest(suffix=suffix):
                as_dir = os.path.join(base, "kroot" + suffix)
                write_file(os.path.join(as_dir, "inner", "f"), b"x")
                self.assertIs(alpine.remove_stale(as_dir + "/"), True)
                as_file = write_file(os.path.join(base, "Image" + suffix), b"x")
                self.assertIs(alpine.remove_stale(as_file), True)
                self.assertIs(alpine.remove_stale(as_file), False)
        self.assertEqual(os.listdir(base), [])

    def test_remove_stale_refuses_live_artifact_names(self):
        base = self.make_dir("base")
        names = ["kroot", "Image", "rootfs.img", "a.new.txt", "a.part2", "newfile", "a.NEW", "a.new.d/x"]
        for name in names:
            write_file(os.path.join(base, name), b"live")
        before = snapshot_tree(base)
        for name in names + ["a.new/.", "a.new/.."]:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    alpine.remove_stale(os.path.join(base, name))
        self.assertEqual(snapshot_tree(base), before)

    def test_remove_stale_never_follows_a_symlink(self):
        victim = self.make_victim()
        before = snapshot_tree(victim)
        base = self.make_dir("base")
        for suffix in (".new", ".old", ".part"):
            link = os.path.join(base, "x" + suffix)
            os.symlink(victim, link)
            self.assertIs(alpine.remove_stale(link + "/"), True)
            self.assertFalse(os.path.lexists(link))
        self.assertEqual(os.listdir(base), [])
        self.assertEqual(snapshot_tree(victim), before)


class AtomicReplaceTests(HermeticTestCase):
    class Boom(Exception):
        pass

    def make_final_dir(self, name="final"):
        final = self.path("out", name)
        write_file(os.path.join(final, "old.txt"), b"old")
        write_file(os.path.join(final, "sub", "old2.txt"), b"old2")
        return final

    def test_atomic_replace_file_swaps_in_on_clean_exit(self):
        final = write_file(self.path("out", "Image"), b"old")
        with alpine.atomic_replace(final) as stage:
            self.assertEqual(stage, final + ".new")
            self.assertFalse(os.path.lexists(stage))
            write_file(stage, b"new")
            self.assertEqual(read_file(final), b"old")  # unchanged until the swap
        self.assertEqual(read_file(final), b"new")
        self.assertEqual(os.listdir(self.path("out")), ["Image"])

    def test_atomic_replace_part_suffix_creates_a_missing_final(self):
        final = self.path("dl", "pkg.apk")
        os.makedirs(os.path.dirname(final))
        with alpine.atomic_replace(final, ".part") as stage:
            self.assertEqual(stage, final + ".part")
            write_file(stage, b"data")
        self.assertEqual(read_file(final), b"data")
        self.assertEqual(os.listdir(os.path.dirname(final)), ["pkg.apk"])

    def test_atomic_replace_accepts_a_trailing_slash(self):
        final = self.make_final_dir()
        with alpine.atomic_replace(final + "/") as stage:
            self.assertEqual(stage, final + ".new")
            os.mkdir(stage)
        self.assertEqual(snapshot_tree(final), [])

    def test_atomic_replace_rejects_other_suffixes_before_touching_anything(self):
        final = write_file(self.path("out", "Image"), b"old")
        stale = write_file(final + ".old", b"stale")
        before = snapshot_tree(self.path("out"))
        for suffix in (".old", ".tmp", "", ".NEW", "new", ".new/"):
            with self.subTest(suffix=suffix):
                with self.assertRaises(ValueError):
                    with alpine.atomic_replace(final, suffix):
                        self.fail("the body must not run")
        self.assertEqual(snapshot_tree(self.path("out")), before)
        self.assertEqual(read_file(stale), b"stale")

    def test_atomic_replace_rejects_paths_without_a_final_name(self):
        for bad in ("", ".", "..", "/"):
            with self.subTest(path=bad):
                with self.assertRaises(ValueError):
                    with alpine.atomic_replace(bad):
                        self.fail("the body must not run")

    def test_atomic_replace_file_exception_keeps_the_previous_file(self):
        final = write_file(self.path("out", "Image"), b"old")
        for exc in (self.Boom, KeyboardInterrupt):
            with self.subTest(exc=exc.__name__):
                with self.assertRaises(exc):
                    with alpine.atomic_replace(final) as stage:
                        write_file(stage, b"partial")
                        raise exc("stop")
                self.assertEqual(read_file(final), b"old")
                self.assertEqual(os.listdir(self.path("out")), ["Image"])

    def test_atomic_replace_exception_with_no_previous_final_leaves_nothing(self):
        final = self.path("out", "Image")
        os.makedirs(os.path.dirname(final))
        with self.assertRaises(self.Boom):
            with alpine.atomic_replace(final) as stage:
                write_file(stage, b"partial")
                raise self.Boom("stop")
        self.assertEqual(os.listdir(os.path.dirname(final)), [])

    def test_atomic_replace_directory_swaps_in_and_drops_the_old_tree(self):
        final = self.make_final_dir()
        os.makedirs(os.path.join(final, "var-empty"))
        os.chmod(os.path.join(final, "var-empty"), 0o555)  # read-only dir in the old tree
        with alpine.atomic_replace(final) as stage:
            write_file(os.path.join(stage, "new.txt"), b"new")
            write_file(os.path.join(stage, "sub", "new2.txt"), b"new2")
            self.assertTrue(os.path.exists(os.path.join(final, "old.txt")))
        self.assertEqual(
            [entry[:2] for entry in snapshot_tree(final)],
            [("new.txt", "f"), ("sub", "d"), ("sub/new2.txt", "f")],
        )
        self.assertEqual(os.listdir(self.path("out")), ["final"])  # no .new, no .old

    def test_atomic_replace_directory_exception_keeps_the_previous_tree(self):
        final = self.make_final_dir()
        before = snapshot_tree(final)
        with self.assertRaises(self.Boom):
            with alpine.atomic_replace(final) as stage:
                write_file(os.path.join(stage, "partial", "x.txt"), b"x")
                os.makedirs(os.path.join(stage, "locked"))
                os.chmod(os.path.join(stage, "locked"), 0o555)
                raise self.Boom("stop")
        self.assertEqual(snapshot_tree(final), before)
        self.assertEqual(os.listdir(self.path("out")), ["final"])

    def test_atomic_replace_body_that_creates_nothing_is_an_error(self):
        final = write_file(self.path("out", "Image"), b"old")
        with self.assertRaises(FileNotFoundError):
            with alpine.atomic_replace(final):
                pass
        self.assertEqual(read_file(final), b"old")
        self.assertEqual(os.listdir(self.path("out")), ["Image"])

    def test_atomic_replace_file_onto_a_directory_fails_and_cleans_up(self):
        final = self.make_final_dir()
        before = snapshot_tree(final)
        with self.assertRaises(OSError):
            with alpine.atomic_replace(final) as stage:
                write_file(stage, b"a file")
        self.assertEqual(snapshot_tree(final), before)
        self.assertEqual(os.listdir(self.path("out")), ["final"])

    def test_atomic_replace_removes_stale_leftovers_before_the_body_runs(self):
        final = write_file(self.path("out", "Image"), b"old")
        victim = self.make_dir("victim")
        write_file(os.path.join(victim, "keep.txt"), b"keep")
        before_victim = snapshot_tree(victim)
        write_file(final + ".new" + "/inner/f", b"stale new")
        os.makedirs(final + ".new/locked")
        os.chmod(final + ".new/locked", 0o555)
        write_file(final + ".old", b"stale old")
        os.symlink(victim, final + ".part")  # a stale symlink, never followed
        with alpine.atomic_replace(final) as stage:
            for leftover in (".new", ".old", ".part"):
                self.assertFalse(os.path.lexists(final + leftover), leftover)
            write_file(stage, b"new")
        self.assertEqual(read_file(final), b"new")
        self.assertEqual(os.listdir(self.path("out")), ["Image"])
        self.assertEqual(snapshot_tree(victim), before_victim)

    def test_atomic_replace_never_follows_a_symlink_at_the_stage_or_old_path(self):
        victim = self.make_dir("victim")
        write_file(os.path.join(victim, "keep.txt"), b"keep")
        before = snapshot_tree(victim)
        final = write_file(self.path("out", "Image"), b"old")
        for fail in (False, True):
            with self.subTest(fail=fail):
                os.symlink(victim, final + ".new")
                os.symlink(victim, final + ".old")
                try:
                    with alpine.atomic_replace(final) as stage:
                        write_file(stage, b"new")
                        if fail:
                            raise self.Boom("stop")
                except self.Boom:
                    pass
                self.assertEqual(snapshot_tree(victim), before)
                self.assertEqual(sorted(os.listdir(self.path("out"))), ["Image"])
                self.assertEqual(read_file(final), b"old" if fail else b"new")
                write_file(final, b"old")

    def test_atomic_replace_replaces_a_final_symlink_without_writing_through_it(self):
        victim_file = write_file(self.path("victim.txt"), b"keep")
        victim_dir = self.make_dir("victim-dir")
        write_file(os.path.join(victim_dir, "keep.txt"), b"keep")
        before_dir = snapshot_tree(victim_dir)

        link = self.path("out", "file-link")
        os.makedirs(os.path.dirname(link))
        os.symlink(victim_file, link)
        with alpine.atomic_replace(link) as stage:
            write_file(stage, b"new")
        self.assertFalse(os.path.islink(link))
        self.assertEqual(read_file(link), b"new")
        self.assertEqual(read_file(victim_file), b"keep")

        dir_link = self.path("out", "dir-link")
        os.symlink(victim_dir, dir_link)
        with alpine.atomic_replace(dir_link) as stage:
            write_file(os.path.join(stage, "new.txt"), b"new")
        self.assertFalse(os.path.islink(dir_link))
        self.assertEqual(os.listdir(dir_link), ["new.txt"])
        self.assertEqual(snapshot_tree(victim_dir), before_dir)
        self.assertEqual(sorted(os.listdir(self.path("out"))), ["dir-link", "file-link"])


class ImportSideEffectTests(HermeticTestCase):
    """Importing alpine starts no process, opens no connection and writes no file (6.9)."""

    PROBE = textwrap.dedent(
        """
        import json, os, sys

        EVENTS = []
        BLOCK = frozenset([
            "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn",
            "os.fork", "os.forkpty", "socket.connect", "socket.getaddrinfo",
            "socket.gethostbyname", "socket.bind", "socket.sendto", "urllib.Request",
        ])
        WATCH = BLOCK | frozenset([
            "os.mkdir", "os.remove", "os.rename", "os.rmdir", "os.chmod", "os.chown",
            "os.link", "os.symlink", "os.truncate", "os.utime", "os.mkfifo", "os.mknod",
            "shutil.copyfile", "shutil.copytree", "shutil.move", "shutil.rmtree",
            "tempfile.mkstemp", "tempfile.mkdtemp",
        ])
        WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC

        def hook(event, args):
            if event == "open":
                mode, flags = args[1], args[2]
                writing = isinstance(mode, str) and any(c in mode for c in "wax+")
                writing = writing or (isinstance(flags, int) and bool(flags & WRITE_FLAGS))
                if writing:
                    EVENTS.append(["open-for-write", str(args[0])])
            elif event in WATCH:
                EVENTS.append([event])
                if event in BLOCK:
                    raise RuntimeError("blocked by the probe: " + event)

        sys.addaudithook(hook)
        sys.path.insert(0, @@IMAGE_DIR@@)
        """
    )

    def run_probe(self, body):
        """Run `body` in a fresh interpreter with an audit hook; return (events, files)."""
        source = (
            self.PROBE.replace("@@IMAGE_DIR@@", repr(_HERE))
            + textwrap.dedent(body)
            + "\nprint(json.dumps(EVENTS))\n"
        )
        self._probes = getattr(self, "_probes", 0) + 1
        cwd = self.make_dir(f"probe-cwd-{self._probes}")
        done = run_tool([sys.executable, "-I", "-B", "-c", source], cwd=cwd, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr.decode("utf-8", "replace"))
        events = json.loads(done.stdout.decode("utf-8").strip().splitlines()[-1])
        return events, sorted(os.listdir(cwd))

    def test_importing_alpine_has_no_side_effects(self):
        events, files = self.run_probe("import alpine\nassert alpine.read_pins")
        self.assertEqual(events, [])
        self.assertEqual(files, [])

    def test_import_probe_detects_processes_network_and_writes(self):
        """Positive control: the probe reports each kind of side effect it looks for."""
        cases = {
            "process": (
                "import subprocess\n"
                "try:\n    subprocess.run(['/usr/bin/true'])\nexcept RuntimeError:\n    pass\n",
                ["subprocess.Popen"],
                [],
            ),
            "network": (
                "import socket\n"
                "try:\n    socket.create_connection(('example.invalid', 80))\n"
                "except RuntimeError:\n    pass\n",
                ["socket.getaddrinfo"],
                [],
            ),
            "file write": (
                "with open('written.txt', 'w') as handle:\n    handle.write('x')\n",
                ["open-for-write"],
                ["written.txt"],
            ),
            "directory": ("import os\nos.mkdir('made')\n", ["os.mkdir"], ["made"]),
        }
        for name, (body, expected_events, expected_files) in cases.items():
            with self.subTest(name):
                events, files = self.run_probe("import alpine\n" + body)
                self.assertEqual([event[0] for event in events], expected_events)
                self.assertEqual(files, expected_files)


class PinsRoundTripPropertyTests(HermeticTestCase):
    """Property 1: PINS round trip (requirement 3 criterion 10).

    **Validates: Requirements 3.10**

    The printer is `print_pins` from section 2 of this file; production code never
    writes a PINS file. The generator only draws value sets that satisfy the
    grammar of requirement 3 criteria 3, 5 and 6, so every case must parse.
    """

    SEED = 0x9115_0001
    CASES = 300  # requirement 22 criterion 7: at least 200 when none is named

    def setUp(self):
        super().setUp()
        self.forbid_processes()  # parsing and printing start no process

    @staticmethod
    def _number(rng):
        """A decimal number text: usually 1 to 3 digits, sometimes 0, padded or long."""
        pick = rng.random()
        if pick < 0.10:
            return "0"
        if pick < 0.20:
            return str(rng.randrange(10**4, 10**9))  # long
        if pick < 0.25:
            return "0" + str(rng.randrange(0, 100))  # leading zero; the grammar allows it
        return str(rng.randrange(1, 1000))

    @staticmethod
    def _sha256_hex(rng):
        pick = rng.random()
        if pick < 0.05:
            return "0" * 64
        if pick < 0.10:
            return "f" * 64
        return "%064x" % rng.getrandbits(256)

    @classmethod
    def _random_pins(cls, rng):
        """One valid value set: the minirootfs release matches the branch."""
        major, minor, patch = cls._number(rng), cls._number(rng), cls._number(rng)
        return {
            "ALPINE_BRANCH": f"v{major}.{minor}",
            "MINIROOTFS": f"alpine-minirootfs-{major}.{minor}.{patch}-aarch64.tar.gz",
            "MINIROOTFS_SHA256": cls._sha256_hex(rng),
            "PNPM_VERSION": ".".join(cls._number(rng) for _ in range(3)),
            "PNPM_SHA256": cls._sha256_hex(rng),
        }

    def _check_round_trip(self, values):
        text = print_pins(values)
        parsed = alpine.parse_pins(text.encode("utf-8"))
        self.assertEqual(parsed, values, "parsing the printed text changed a value")
        self.assertEqual(
            print_pins(parsed), text, "printing the parsed values changed the text"
        )

    # Feature: guest-image, Property 1: PINS round trip
    def test_pins_round_trip_property(self):
        self._for_all(self.SEED, self.CASES, self._random_pins, self._check_round_trip)

    def test_pins_round_trip_generator_covers_the_value_space(self):
        """Guard against a degenerate generator: the cases must actually differ."""
        rng = random.Random(self.SEED)
        cases = [self._random_pins(rng) for _ in range(self.CASES)]
        for key in KEYS:
            distinct = {case[key] for case in cases}
            self.assertGreater(len(distinct), self.CASES // 2, key)
        self.assertTrue(any(case["PNPM_SHA256"] == "0" * 64 for case in cases))
        self.assertTrue(any(case["PNPM_SHA256"] == "f" * 64 for case in cases))
        parts = [part for case in cases for part in case["ALPINE_BRANCH"][1:].split(".")]
        self.assertTrue(any(len(part) >= 5 for part in parts), "long numbers")
        self.assertTrue(
            any(len(part) > 1 and part.startswith("0") for part in parts), "leading zeros"
        )
        for case in cases:  # every case satisfies the pairing rule of criterion 5
            branch = case["ALPINE_BRANCH"][1:]
            self.assertTrue(
                case["MINIROOTFS"].startswith(f"alpine-minirootfs-{branch}."), case
            )


# ---------------------------------------------------------------------------
# Download and cache tests (requirement 6)
# ---------------------------------------------------------------------------
#
# alpine.download() is the only code that runs /usr/bin/curl. These tests swap
# the name `subprocess` inside `alpine` for a stand-in whose run() plays curl: it
# writes the bytes a test scripted to the path after `--output`, or ends with a
# status. No real curl, socket or process is started (DownloadTestCase also makes
# subprocess.Popen fail). The harness replaced alpine.download by a function that
# fails the test; DownloadTestCase puts the real one back, because the real one is
# what is under test here.

BRANCH = "v3.99"
APK_NAME = "pkg-1.2.3-r0.apk"
MIRROR = "https://dl-cdn.alpinelinux.org/alpine"
MEMORY_LIMIT = 32 * 1024 * 1024  # an over-cap file must never be read into memory

# File names that requirement 6 criterion 3 refuses. Joined record names come first.
BAD_FILE_NAMES = [
    "../evil-1.0-r0.apk", "pkg-1.0/../x.apk", "pkg 1.0.apk", "pkg-1.0-r0.apk\n",
    "", ".", "..", ".hidden", "-dash", "_under", "+plus", "a/b", "../a", "/etc/passwd",
    "a\\b", "a b", "a\n", "\na", "a\r", "a\t", "a\x00b", "a:b", "a?b", "a#b", "a%2fb",
    "a;b", "$(x)", "\u00e9", "a\u00e9", "\u0663", "x" * 256,
]
NOT_TEXT = [None, 5, b"abc", ["a"]]
# cache_name=None means "use the file name", so None is not a bad cache name.
BAD_CACHE_NAMES = BAD_FILE_NAMES + [5, b"abc", ["a"]]


def write_sparse(path, size):
    """Create a file of `size` bytes that takes no disk space and no memory."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as handle:
        handle.truncate(size)


class PeakMemory:
    """Context manager: the peak of the Python allocations made inside the block."""

    peak = None

    def __enter__(self):
        tracemalloc.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        return False


class CurlFailure:
    """A scripted curl run that ends with a non-zero status."""

    def __init__(self, status, stderr=b"", partial=None):
        self.status = status
        self.stderr = stderr
        self.partial = partial  # bytes curl left behind in the output file, or None


class FakeCurl:
    """Stands in for subprocess.run inside `alpine`: plays curl and records every run.

    Queue one response per expected run. A response is bytes (curl succeeds and
    writes them), a CurlFailure, or a function of the output path that creates
    the file itself and returns nothing. A run without a queued response is a
    test failure.
    """

    def __init__(self, test):
        self.test = test
        self.responses = []
        self.calls = []

    def queue(self, *responses):
        self.responses.extend(responses)

    def __call__(self, argv, **kwargs):
        if not isinstance(argv, list) or "--output" not in argv:
            self.test.unexpected_curl.append(argv)
            raise AssertionError(f"curl must run with an argument list that has --output: {argv!r}")
        output = argv[argv.index("--output") + 1]
        final = output[: -len(".part")] if output.endswith(".part") else None
        self.calls.append(
            types.SimpleNamespace(
                argv=list(argv),
                kwargs=kwargs,
                output=output,
                part_existed=os.path.lexists(output),
                final_existed=final is not None and os.path.lexists(final),
                listing=sorted(os.listdir(os.path.dirname(output))),
            )
        )
        if not self.responses:
            self.test.unexpected_curl.append(list(argv))
            raise AssertionError("curl was run more often than the test scripted")
        response = self.responses.pop(0)
        if isinstance(response, CurlFailure):
            if response.partial is not None:
                write_file(output, response.partial)
            return subprocess.CompletedProcess(argv, response.status, b"", response.stderr)
        if callable(response):
            response(output)
        else:
            write_file(output, response)
        return subprocess.CompletedProcess(argv, 0, b"", b"")


class Verifier:
    """A verify function that records the bytes it was given."""

    def __init__(self, error=None, inspect=None, result="accepted"):
        self.error = error
        self.inspect = inspect  # called with the bytes, before `error` is raised
        self.result = result
        self.received = []

    def __call__(self, data):
        self.received.append(data)
        if self.inspect is not None:
            self.inspect(data)
        if self.error is not None:
            raise self.error
        return self.result


class RefusalMixin:
    """assert_refused for the download tests."""

    def assert_refused(self, call):
        """`call` raises VerificationError whose text is printable ASCII; return the text."""
        with self.assertRaises(alpine.VerificationError) as caught:
            call()
        text = str(caught.exception)
        self.assertTrue(text.isascii() and text.isprintable(), ascii(text))
        return text


class DownloadTestCase(RefusalMixin, HermeticTestCase):
    """Real alpine.download and fetch_verified, with curl played by FakeCurl."""

    def setUp(self):
        super().setUp()
        self.forbid_processes()
        self.unexpected_curl = []
        self.cache = self.path("cache")  # Cache_Dir; the code under test creates it
        self.curl = FakeCurl(self)
        self.patch_object(
            alpine,
            "subprocess",
            types.SimpleNamespace(
                run=self.curl,
                DEVNULL=subprocess.DEVNULL,
                CompletedProcess=subprocess.CompletedProcess,
            ),
        )
        self.patch_object(alpine, "download", self._real_download)
        self.addCleanup(self._assert_every_curl_run_was_scripted)

    def _assert_every_curl_run_was_scripted(self):
        self.assertEqual(self.unexpected_curl, [], "curl ran without a scripted response")
        self.assertEqual(self.curl.responses, [], "a scripted curl response was never used")

    def dl_path(self, *parts):
        return os.path.join(self.cache, "dl", *parts)

    def dl_listing(self):
        try:
            return sorted(os.listdir(self.dl_path()))
        except FileNotFoundError:
            return []

    def run_download(self, name=APK_NAME, repository="main", **kwargs):
        return alpine.download(self.cache, BRANCH, repository, name, **kwargs)

    def run_fetch(self, verify, name=APK_NAME, repository="main", **kwargs):
        return alpine.fetch_verified(self.cache, BRANCH, repository, name, verify, **kwargs)


class DownloadUrlTests(RefusalMixin, HermeticTestCase):
    """download_url: the only place a URL is built (requirement 6 criteria 2 and 3)."""

    def test_download_url_builds_one_mirror_url_per_section(self):
        cases = [
            ("main", APK_NAME, f"{MIRROR}/v3.99/main/aarch64/{APK_NAME}"),
            ("community", APK_NAME, f"{MIRROR}/v3.99/community/aarch64/{APK_NAME}"),
            (
                None,
                VALID_PINS["MINIROOTFS"],
                f"{MIRROR}/v3.99/releases/aarch64/{VALID_PINS['MINIROOTFS']}",
            ),
            ("main", "a" * 255, f"{MIRROR}/v3.99/main/aarch64/{'a' * 255}"),
        ]
        for repository, name, expected in cases:
            with self.subTest(repository=repository, name=name[:30]):
                self.assertEqual(alpine.download_url(BRANCH, repository, name), expected)
        self.assertEqual(
            alpine.download_url("v10.2", "main", "a"), f"{MIRROR}/v10.2/main/aarch64/a"
        )

    def test_download_url_refuses_a_branch_that_is_not_v_major_minor(self):
        bad = [
            "", "3.24", "v3", "v3.", "v.24", "v3.24.1", "V3.24", "edge", "latest-stable",
            "v3.24/", "/v3.24", "v3.24\n", "\nv3.24", "v3.24 ", "../v3.24", "v3.24/../../x",
            "v3x24", "v\u0663.\u0664",
        ] + NOT_TEXT
        for branch in bad:
            with self.subTest(branch=ascii(branch)):
                self.assert_refused(lambda: alpine.download_url(branch, "main", APK_NAME))

    def test_download_url_refuses_a_repository_other_than_main_community_or_none(self):
        bad = [
            "", "testing", "Main", "COMMUNITY", "main/", "/main", "main\n", " main", "..",
            "../main", "main/../community", "releases", "main,community",
        ] + [5, b"main", ["main"]]
        for repository in bad:
            with self.subTest(repository=ascii(repository)):
                self.assert_refused(lambda: alpine.download_url(BRANCH, repository, APK_NAME))

    def test_download_url_refuses_a_file_name_that_breaks_the_name_rule(self):
        for name in BAD_FILE_NAMES + NOT_TEXT:
            for repository in ("main", None):
                with self.subTest(name=ascii(name)[:40], repository=repository):
                    self.assert_refused(lambda: alpine.download_url(BRANCH, repository, name))


class NameRuleFromRecordTests(HermeticTestCase):
    """A package name or version taken from an index record obeys the same rule (6.3)."""

    @staticmethod
    def record_text(name="pkg", version="1.2.3-r0"):
        return f"C:Q1{'A' * 27}=\nP:{name}\nV:{version}\nA:aarch64\n\n"

    # Values that one line of Index_Text can hold. "\n" cannot be part of a value.
    BAD_VALUES = [name for name in BAD_FILE_NAMES if "\n" not in name] + [" pkg", "pkg "]

    def test_record_name_and_version_that_match_the_rule_make_an_apk_file_name(self):
        (record,) = alpine.parse_index_text(self.record_text())
        self.assertEqual((record.P, record.V), ("pkg", "1.2.3-r0"))
        self.assertEqual(
            alpine.download_url(BRANCH, "main", f"{record.P}-{record.V}.apk"),
            f"{MIRROR}/v3.99/main/aarch64/pkg-1.2.3-r0.apk",
        )

    def test_record_package_name_outside_the_name_rule_is_refused(self):
        for value in self.BAD_VALUES:
            with self.subTest(value=ascii(value)[:40]):
                with self.assertRaises(alpine.VerificationError) as caught:
                    alpine.parse_index_text(self.record_text(name=value))
                text = str(caught.exception)
                self.assertIn("record 1", text)
                self.assertIn("field P", text)
                self.assertTrue(text.isascii() and text.isprintable(), ascii(text))

    def test_record_version_outside_the_name_rule_is_refused(self):
        for value in self.BAD_VALUES:
            with self.subTest(value=ascii(value)[:40]):
                with self.assertRaises(alpine.VerificationError) as caught:
                    alpine.parse_index_text(self.record_text(version=value))
                text = str(caught.exception)
                self.assertIn("record 1", text)
                self.assertIn("field V", text)
                self.assertTrue(text.isascii() and text.isprintable(), ascii(text))


class DownloadCurlTests(DownloadTestCase):
    """alpine.download: the curl run (requirement 6 criteria 1, 4, 5 and 6)."""

    def test_download_runs_curl_with_the_exact_argument_list(self):
        self.curl.queue(b"apk bytes")
        data = self.run_download()
        self.assertEqual(data, b"apk bytes")
        self.assertEqual(len(self.curl.calls), 1)
        call = self.curl.calls[0]
        part = self.dl_path(APK_NAME + ".part")
        url = f"{MIRROR}/v3.99/main/aarch64/{APK_NAME}"
        self.assertEqual(
            call.argv,
            [
                "/usr/bin/curl", "--fail", "--silent", "--show-error",
                "--proto", "=https", "--proto-redir", "=https",
                "--connect-timeout", "30", "--max-time", "900",
                "--max-filesize", "536870912",
                "--output", part, url,
            ],
        )
        self.assertEqual(call.argv[-1], alpine.download_url(BRANCH, "main", APK_NAME))
        self.assertTrue(all(isinstance(item, str) for item in call.argv))  # a list, no shell string
        self.assertFalse(call.kwargs.get("shell", False))

    def test_download_uses_the_releases_url_for_a_repository_of_none(self):
        name = VALID_PINS["MINIROOTFS"]
        self.curl.queue(b"minirootfs")
        self.assertEqual(self.run_download(name, repository=None), b"minirootfs")
        self.assertEqual(
            self.curl.calls[0].argv[-1], f"{MIRROR}/v3.99/releases/aarch64/{name}"
        )
        self.assertEqual(self.curl.calls[0].output, self.dl_path(name + ".part"))

    def test_download_returns_the_bytes_and_leaves_only_the_part_file(self):
        self.curl.queue(b"some bytes")
        data = self.run_download()
        self.assertEqual(data, b"some bytes")
        self.assertIs(type(data), bytes)
        call = self.curl.calls[0]
        self.assertEqual((call.part_existed, call.final_existed), (False, False))
        # download() alone never gives a file its final name; fetch_verified does.
        self.assertEqual(self.dl_listing(), [APK_NAME + ".part"])
        self.assertEqual(read_file(self.dl_path(APK_NAME + ".part")), b"some bytes")

    def test_download_creates_the_dl_directory_when_it_is_absent(self):
        self.assertFalse(os.path.exists(self.cache))
        self.curl.queue(b"x")
        self.run_download()
        self.assertTrue(os.path.isdir(self.dl_path()))

    def test_download_curl_failure_removes_the_part_and_names_status_and_file(self):
        for status in (22, 6, 28, 35, 63):
            with self.subTest(status=status):
                before = len(self.curl.calls)
                self.curl.queue(
                    CurlFailure(status, stderr=b"curl: failure \x1b[31m\n", partial=b"half")
                )
                with self.assertRaises(OSError) as caught:
                    self.run_download()
                text = str(caught.exception)
                self.assertRegex(text, rf"\b{status}\b")
                self.assertIn(APK_NAME, text)
                self.assertIn("curl: failure", text)  # curl's own message is kept ...
                self.assertTrue(text.isascii() and text.isprintable(), ascii(text))  # ... escaped
                if status == 63:
                    self.assertIn("download cap", text)
                self.assertEqual(len(self.curl.calls) - before, 1)
                self.assertEqual(self.dl_listing(), [])  # no .part, no final file

    def test_download_removes_the_part_file_when_the_run_is_interrupted(self):
        def interrupted(output):
            write_file(output, b"half")
            raise KeyboardInterrupt

        self.curl.queue(interrupted)
        with self.assertRaises(KeyboardInterrupt):
            self.run_download()
        self.assertEqual(self.dl_listing(), [])

    def test_download_removes_a_stale_part_before_curl_runs_without_following_a_symlink(self):
        victim = write_file(self.path("victim.txt"), b"keep")
        part = self.dl_path(APK_NAME + ".part")
        os.makedirs(os.path.dirname(part))
        for kind in ("symlink", "file"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    os.symlink(victim, part)
                else:
                    write_file(part, b"stale bytes from an earlier run")
                self.curl.queue(b"fresh")
                self.assertEqual(self.run_download(), b"fresh")
                self.assertFalse(self.curl.calls[-1].part_existed)
                self.assertFalse(os.path.islink(part))
                self.assertEqual(read_file(part), b"fresh")
                self.assertEqual(read_file(victim), b"keep")
                os.unlink(part)

    def test_download_refuses_a_file_over_the_cap_and_removes_it(self):
        self.patch_object(alpine, "DOWNLOAD_CAP", 1000)
        self.curl.queue(b"x" * 1001)
        text = self.assert_refused(self.run_download)
        self.assertIn(APK_NAME, text)
        self.assertIn("download cap", text)
        self.assertEqual(self.dl_listing(), [])
        # curl is told the same cap, and a file of exactly that size is accepted.
        argv = self.curl.calls[0].argv
        self.assertEqual(argv[argv.index("--max-filesize") + 1], "1000")
        self.curl.queue(b"x" * 1000)
        self.assertEqual(len(self.run_download()), 1000)

    def test_download_refuses_a_part_file_that_is_a_symlink_or_not_a_regular_file(self):
        victim = write_file(self.path("victim.txt"), b"victim data")

        def symlink_to_victim(output):
            os.symlink(victim, output)

        def fifo(output):
            os.mkfifo(output)

        for name, make in (("symlink", symlink_to_victim), ("fifo", fifo)):
            with self.subTest(name):
                self.curl.queue(make)
                with time_limit(20):  # a FIFO that was read would hang
                    with self.assertRaises(OSError):
                        self.run_download()
                self.assertEqual(self.dl_listing(), [])
                self.assertEqual(read_file(victim), b"victim data")

    def test_download_never_reads_an_oversize_file_into_memory(self):
        self.curl.queue(lambda output: write_sparse(output, alpine.DOWNLOAD_CAP + 1))
        with PeakMemory() as memory:
            text = self.assert_refused(self.run_download)
        self.assertIn("download cap", text)
        self.assertLess(memory.peak, MEMORY_LIMIT)
        self.assertEqual(self.dl_listing(), [])

    def test_download_uses_cache_name_for_the_dl_file_and_file_name_for_the_url(self):
        index = "APKINDEX.tar.gz"
        cache_name = "APKINDEX-v3.99-community.tar.gz"
        self.curl.queue(b"index bytes")
        self.assertEqual(
            self.run_download(index, repository="community", cache_name=cache_name),
            b"index bytes",
        )
        call = self.curl.calls[0]
        self.assertEqual(call.argv[-1], f"{MIRROR}/v3.99/community/aarch64/{index}")
        self.assertEqual(call.output, self.dl_path(cache_name + ".part"))
        self.assertEqual(self.dl_listing(), [cache_name + ".part"])

    def test_download_refuses_a_bad_name_before_curl_runs(self):
        for name in BAD_FILE_NAMES + NOT_TEXT:
            with self.subTest(file_name=ascii(name)[:40]):
                self.assert_refused(lambda: self.run_download(name))
        for name in BAD_CACHE_NAMES:
            with self.subTest(cache_name=ascii(name)[:40]):
                self.assert_refused(lambda: self.run_download(APK_NAME, cache_name=name))
        self.assertEqual(self.curl.calls, [])
        self.assertEqual(self.dl_listing(), [])
        self.assertEqual(snapshot_tree(self.tmp), [])  # nothing created anywhere


class FetchVerifiedTests(DownloadTestCase):
    """alpine.fetch_verified: the download cache (requirement 6 criteria 4 and 6 to 8, 10)."""

    def test_fetch_verified_fresh_download_is_renamed_only_after_verification_accepts(self):
        part, final = self.dl_path(APK_NAME + ".part"), self.dl_path(APK_NAME)
        seen = {}

        def inspect(data):
            seen["listing"] = self.dl_listing()
            seen["part"] = read_file(part) if os.path.isfile(part) else None

        verifier = Verifier(inspect=inspect, result=("records", 3))
        self.curl.queue(b"fresh apk bytes")
        result = self.run_fetch(verifier)
        self.assertEqual(result, ("records", 3))  # whatever verify returns
        self.assertEqual(verifier.received, [b"fresh apk bytes"])
        self.assertIs(type(verifier.received[0]), bytes)  # verification takes bytes (6.10)
        # While verify ran, only the .part file existed; afterwards only the final one.
        self.assertEqual(seen, {"listing": [APK_NAME + ".part"], "part": b"fresh apk bytes"})
        self.assertEqual(self.dl_listing(), [APK_NAME])
        self.assertEqual(read_file(final), b"fresh apk bytes")
        self.assertEqual(len(self.curl.calls), 1)
        self.assertEqual(self.curl.calls[0].argv[-1], alpine.download_url(BRANCH, "main", APK_NAME))

    def test_fetch_verified_cache_hit_is_verified_again_and_not_downloaded(self):
        self.curl.queue(b"apk bytes")
        self.run_fetch(Verifier())
        self.assertEqual(len(self.curl.calls), 1)

        second = Verifier(result="second")
        self.assertEqual(self.run_fetch(second), "second")
        self.assertEqual(len(self.curl.calls), 1)  # no second download
        self.assertEqual(second.received, [b"apk bytes"])  # the same check, on the same bytes
        self.assertIs(type(second.received[0]), bytes)
        self.assertEqual(self.dl_listing(), [APK_NAME])

        # A file that someone put into dl/ is checked the same way.
        write_file(self.dl_path("seeded-1.0-r0.apk"), b"seeded bytes")
        third = Verifier()
        self.run_fetch(third, name="seeded-1.0-r0.apk")
        self.assertEqual(third.received, [b"seeded bytes"])
        self.assertEqual(len(self.curl.calls), 1)

    def test_fetch_verified_reads_a_cached_file_exactly_once(self):
        final = self.dl_path(APK_NAME)
        write_file(final, b"cached bytes")
        opened = []
        real_open = os.open

        def recording_open(path, *args, **kwargs):
            if os.fspath(path) == final:
                opened.append(path)
            return real_open(path, *args, **kwargs)

        self.patch_object(os, "open", recording_open)
        verifier = Verifier()
        self.run_fetch(verifier)
        self.assertEqual(verifier.received, [b"cached bytes"])
        self.assertEqual(opened, [final])

    def test_fetch_verified_cache_hit_verifies_the_bytes_that_are_on_disk(self):
        final = self.dl_path(APK_NAME)
        for content in (b"first", b"second, and longer", b""):
            with self.subTest(content=content):
                write_file(final, content)
                verifier = Verifier()
                self.run_fetch(verifier)
                self.assertEqual(verifier.received, [content])
        self.assertEqual(self.curl.calls, [])

    def test_fetch_verified_verification_failure_on_fresh_download_removes_it_and_does_not_retry(
        self,
    ):
        self.curl.queue(b"bad bytes")
        verifier = Verifier(error=alpine.VerificationError("digest does not match"))
        text = self.assert_refused(lambda: self.run_fetch(verifier))
        self.assertTrue(text.startswith(APK_NAME + ": "), text)  # names the file ...
        self.assertIn("digest does not match", text)  # ... and the failed check
        self.assertNotIn("bad bytes", text)
        self.assertEqual(self.dl_listing(), [])
        self.assertEqual(len(self.curl.calls), 1)  # one download, no second attempt
        self.assertEqual(verifier.received, [b"bad bytes"])

        # The next run starts from nothing: it downloads again and keeps the good file.
        self.curl.queue(b"good bytes")
        good = Verifier()
        self.run_fetch(good)
        self.assertEqual(good.received, [b"good bytes"])
        self.assertEqual(len(self.curl.calls), 2)
        self.assertEqual(self.dl_listing(), [APK_NAME])

    def test_fetch_verified_verification_failure_on_cached_file_removes_it_and_does_not_download(
        self,
    ):
        write_file(self.dl_path(APK_NAME), b"tampered")
        verifier = Verifier(error=alpine.VerificationError("digest does not match"))
        text = self.assert_refused(lambda: self.run_fetch(verifier))
        self.assertTrue(text.startswith(APK_NAME + ": "), text)
        self.assertIn("digest does not match", text)
        self.assertEqual(verifier.received, [b"tampered"])
        self.assertEqual(self.dl_listing(), [])
        self.assertEqual(self.curl.calls, [])  # no download attempt in the same run

        self.curl.queue(b"good bytes")
        self.run_fetch(Verifier())
        self.assertEqual(read_file(self.dl_path(APK_NAME)), b"good bytes")

    def test_fetch_verified_other_errors_remove_a_pending_part_and_keep_a_cached_file(self):
        for error in (RuntimeError("boom"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__, state="fresh download"):
                self.curl.queue(b"bytes")
                with self.assertRaises(type(error)):
                    self.run_fetch(Verifier(error=error))
                self.assertEqual(self.dl_listing(), [])
            with self.subTest(error=type(error).__name__, state="cached file"):
                write_file(self.dl_path(APK_NAME), b"cached")
                with self.assertRaises(type(error)):
                    self.run_fetch(Verifier(error=error))
                self.assertEqual(self.dl_listing(), [APK_NAME])
                self.assertEqual(read_file(self.dl_path(APK_NAME)), b"cached")
                os.unlink(self.dl_path(APK_NAME))

    def test_fetch_verified_curl_failure_verifies_nothing_and_leaves_dl_empty(self):
        self.curl.queue(CurlFailure(22, stderr=b"curl: not found\n", partial=b"<html>"))
        verifier = Verifier()
        with self.assertRaises(OSError) as caught:
            self.run_fetch(verifier)
        self.assertIn(APK_NAME, str(caught.exception))
        self.assertEqual(verifier.received, [])
        self.assertEqual(self.dl_listing(), [])

    def test_fetch_verified_oversize_download_is_refused_before_verification(self):
        self.patch_object(alpine, "DOWNLOAD_CAP", 1000)
        self.curl.queue(b"x" * 1001, b"x" * 1000)
        verifier = Verifier()
        text = self.assert_refused(lambda: self.run_fetch(verifier))
        self.assertIn(APK_NAME, text)
        self.assertIn("download cap", text)
        self.assertEqual(verifier.received, [])
        self.assertEqual(self.dl_listing(), [])
        # Positive control: exactly at the cap goes through.
        self.run_fetch(verifier)
        self.assertEqual([len(item) for item in verifier.received], [1000])
        self.assertEqual(self.dl_listing(), [APK_NAME])

    def test_fetch_verified_oversize_cached_file_is_removed_and_never_verified(self):
        self.patch_object(alpine, "DOWNLOAD_CAP", 1000)
        final = self.dl_path(APK_NAME)
        write_file(final, b"x" * 1001)
        verifier = Verifier()
        text = self.assert_refused(lambda: self.run_fetch(verifier))
        self.assertIn("download cap", text)
        self.assertEqual(verifier.received, [])
        self.assertEqual(self.dl_listing(), [])
        self.assertEqual(self.curl.calls, [])
        # Positive control: a cached file of exactly the cap size is verified.
        write_file(final, b"x" * 1000)
        self.run_fetch(verifier)
        self.assertEqual([len(item) for item in verifier.received], [1000])

    def test_fetch_verified_never_reads_an_oversize_file_into_memory(self):
        verifier = Verifier()
        with PeakMemory() as fresh:
            self.curl.queue(lambda output: write_sparse(output, alpine.DOWNLOAD_CAP + 1))
            self.assert_refused(lambda: self.run_fetch(verifier))
        self.assertLess(fresh.peak, MEMORY_LIMIT)
        self.assertEqual(self.dl_listing(), [])
        with PeakMemory() as cached:
            write_sparse(self.dl_path(APK_NAME), alpine.DOWNLOAD_CAP + 1)
            self.assert_refused(lambda: self.run_fetch(verifier))
        self.assertLess(cached.peak, MEMORY_LIMIT)
        self.assertEqual(self.dl_listing(), [])
        self.assertEqual(verifier.received, [])

    def test_fetch_verified_replaces_a_cache_entry_that_is_not_a_regular_file(self):
        outside = self.make_dir("outside")
        victim_file = write_file(os.path.join(outside, "victim.txt"), b"victim data")
        victim_dir = self.make_dir("outside", "dir")
        write_file(os.path.join(victim_dir, "keep.txt"), b"keep")
        before = snapshot_tree(outside)

        def live_symlink(final):
            os.symlink(victim_file, final)

        def dangling_symlink(final):
            os.symlink(os.path.join(outside, "missing"), final)

        def directory_symlink(final):
            os.symlink(victim_dir, final)

        def directory(final):
            write_file(os.path.join(final, "inner", "file"), b"inner")

        def fifo(final):
            os.mkfifo(final)

        makers = [
            ("live symlink", live_symlink),
            ("dangling symlink", dangling_symlink),
            ("directory symlink", directory_symlink),
            ("directory", directory),
            ("fifo", fifo),
        ]
        for index, (name, make) in enumerate(makers):
            with self.subTest(name):
                self.cache = self.path(f"cache-{index}")
                os.makedirs(self.dl_path())
                make(self.dl_path(APK_NAME))
                self.curl.queue(b"downloaded")
                verifier = Verifier()
                with time_limit(20):  # a FIFO that was opened would hang
                    self.run_fetch(verifier)
                self.assertEqual(verifier.received, [b"downloaded"])  # not the entry's content
                self.assertEqual(self.dl_listing(), [APK_NAME])
                info = os.lstat(self.dl_path(APK_NAME))
                self.assertTrue(stat.S_ISREG(info.st_mode), name)
                self.assertEqual(read_file(self.dl_path(APK_NAME)), b"downloaded")
                self.assertEqual(snapshot_tree(outside), before)  # nothing was followed

    def test_fetch_verified_refuses_a_cached_file_that_changed_while_it_was_read(self):
        final = write_file(self.dl_path(APK_NAME), b"0123456789")
        real_fstat = os.fstat

        def outdated_size(fd):
            # Report 5 bytes for a regular file that holds 10, as if it had grown.
            info = real_fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                return info
            fields = list(info)
            fields[6] = 5  # st_size
            return os.stat_result(tuple(fields))

        self.patch_object(os, "fstat", outdated_size)
        verifier = Verifier()
        with self.assertRaises(OSError) as caught:
            self.run_fetch(verifier)
        self.assertIn("changed while it was read", str(caught.exception))
        self.assertEqual(verifier.received, [])  # nothing is verified from a moving file
        self.assertEqual(read_file(final), b"0123456789")  # not a verification failure

    def test_fetch_verified_replaces_a_stale_part_file(self):
        write_file(self.dl_path(APK_NAME + ".part"), b"stale bytes from an earlier run")
        self.curl.queue(b"fresh")
        verifier = Verifier()
        self.run_fetch(verifier)
        self.assertEqual(verifier.received, [b"fresh"])
        self.assertFalse(self.curl.calls[0].part_existed)
        self.assertEqual(self.dl_listing(), [APK_NAME])

    def test_fetch_verified_uses_the_releases_url_when_the_repository_is_none(self):
        name = VALID_PINS["MINIROOTFS"]
        self.curl.queue(b"minirootfs bytes")
        verifier = Verifier()
        self.run_fetch(verifier, name=name, repository=None)
        self.assertEqual(self.curl.calls[0].argv[-1], f"{MIRROR}/v3.99/releases/aarch64/{name}")
        self.assertEqual(verifier.received, [b"minirootfs bytes"])
        self.assertEqual(self.dl_listing(), [name])

    def test_fetch_verified_cache_name_keeps_two_indexes_with_one_mirror_name_apart(self):
        index = "APKINDEX.tar.gz"
        names = {
            "main": "APKINDEX-v3.99-main.tar.gz",
            "community": "APKINDEX-v3.99-community.tar.gz",
        }
        bodies = {"main": b"main index", "community": b"community index"}
        for repository in ("main", "community"):
            self.curl.queue(bodies[repository])
            verifier = Verifier()
            self.run_fetch(
                verifier, name=index, repository=repository, cache_name=names[repository]
            )
            self.assertEqual(verifier.received, [bodies[repository]])
        self.assertEqual(
            [call.argv[-1] for call in self.curl.calls],
            [f"{MIRROR}/v3.99/main/aarch64/{index}", f"{MIRROR}/v3.99/community/aarch64/{index}"],
        )
        self.assertEqual(self.dl_listing(), sorted(names.values()))
        for repository in ("main", "community"):
            self.assertEqual(read_file(self.dl_path(names[repository])), bodies[repository])

        # Each is a cache hit under its own name: verify sees its own bytes, curl is not run.
        for repository in ("main", "community"):
            verifier = Verifier()
            self.run_fetch(
                verifier, name=index, repository=repository, cache_name=names[repository]
            )
            self.assertEqual(verifier.received, [bodies[repository]])
        self.assertEqual(len(self.curl.calls), 2)

        # A failed check names the file as it is called in dl/ and removes only that file.
        failing = Verifier(error=alpine.VerificationError("signature check failed"))
        text = self.assert_refused(
            lambda: self.run_fetch(
                failing, name=index, repository="main", cache_name=names["main"]
            )
        )
        self.assertTrue(text.startswith(names["main"] + ": "), text)
        self.assertEqual(self.dl_listing(), [names["community"]])

    def test_fetch_verified_refuses_a_bad_name_before_doing_anything(self):
        write_file(self.dl_path("keep-1.0-r0.apk"), b"keep")
        before = snapshot_tree(self.tmp)
        verifier = Verifier()
        for name in BAD_FILE_NAMES + NOT_TEXT:
            with self.subTest(file_name=ascii(name)[:40]):
                self.assert_refused(lambda: self.run_fetch(verifier, name=name))
        for name in BAD_CACHE_NAMES:
            with self.subTest(cache_name=ascii(name)[:40]):
                self.assert_refused(
                    lambda: self.run_fetch(verifier, name=APK_NAME, cache_name=name)
                )
        self.assertEqual(self.curl.calls, [])
        self.assertEqual(verifier.received, [])
        self.assertEqual(snapshot_tree(self.tmp), before)  # nothing created, changed or removed


# ---------------------------------------------------------------------------
# Index verification and parsing tests (requirements 7 and 8)
# ---------------------------------------------------------------------------
#
# The builders below make a synthetic Index_Archive from nothing: two gzip
# streams, a signature member in the first, `DESCRIPTION` and `APKINDEX` in the
# second, and a real RSA signature made with /usr/bin/openssl over the exact
# compressed bytes of the second stream. Keys are generated at run time in a
# temporary directory that is outside every Key_Dir and removed at exit. One key
# pair is made per test run and reused: `openssl genrsa` takes about a second.
#
# Tests that must show "nothing was started" build their archives first and then
# call forbid_processes(), so a refusal that still ran openssl fails the test.

MARKER = "marker-8c1d4f"  # in the synthetic index content; must never appear in an error message
SIGNER_KEY_NAME = "airlock-test@example.invalid-0001.rsa.pub"


class SigningKeys:
    """RSA key pairs made on first use with /usr/bin/openssl, removed at interpreter exit."""

    def __init__(self):
        self._root = None
        self._pairs = {}

    def pair(self, label):
        """Return (private key path, public key path) of the pair called `label`."""
        if label not in self._pairs:
            if self._root is None:
                self._root = tempfile.mkdtemp(prefix="airlock-image-keys-")
                atexit.register(shutil.rmtree, self._root, True)
            self._pairs[label] = make_rsa_keypair(
                os.path.join(self._root, "private", label + ".key"),
                os.path.join(self._root, "public", label + ".pub"),
            )
        return self._pairs[label]


SIGNING_KEYS = SigningKeys()


def fake_checksum(label):
    """A well-formed `C:` value (`Q1` + base64 of a SHA-1) for a synthetic record."""
    return "Q1" + base64.b64encode(hashlib.sha1(label.encode("ascii")).digest()).decode("ascii")


SAMPLE_RECORDS = (
    alpine.IndexRecord(
        P="musl", V="1.2.5-r10", A="aarch64", C=fake_checksum("musl"),
        p=("so:libc.musl-aarch64.so.1=1",), k=9, S=391_000,
    ),
    alpine.IndexRecord(
        P="busybox", V="1.37.0-r30", A="aarch64", C=fake_checksum("busybox"),
        D=("so:libc.musl-aarch64.so.1", "!busybox-extras"), p=("cmd:sh", "cmd:ls=1.37"),
    ),
    alpine.IndexRecord(
        P="alpine-release", V="3.24.1-r0", A="noarch", C=fake_checksum("alpine-release"),
        D=("alpine-baselayout",), S=1234,
    ),
)


def index_text_from_records(records):
    """Serialize IndexRecords to Index_Text: one `X:value` line per field, blank-line separated.

    Every record also gets a `T:` line that holds MARKER. The parser drops `T:`, so
    a MARKER in an error message shows that index content reached the message.
    """
    blocks = []
    for record in records:
        lines = [f"C:{record.C}", f"P:{record.P}", f"V:{record.V}", f"A:{record.A}"]
        if record.S is not None:
            lines.append(f"S:{record.S}")
        lines.append(f"T:synthetic package {MARKER}")
        if record.D:
            lines.append("D:" + " ".join(record.D))
        if record.p:
            lines.append("p:" + " ".join(record.p))
        if record.k:
            lines.append(f"k:{record.k}")
        blocks.append("\n".join(lines) + "\n")
    return "\n".join(blocks) + "\n"


def tar_entry(name, data=b"", kind=tarfile.REGTYPE, linkname=""):
    """One tar member (GNU format, so names over 100 bytes work) as bytes."""
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = 0o644
    info.mtime = 0
    info.linkname = linkname
    regular = kind in (tarfile.REGTYPE, tarfile.AREGTYPE)
    info.size = len(data) if regular else 0
    header = info.tobuf(tarfile.GNU_FORMAT, "utf-8", "surrogateescape")
    return header + (data + b"\0" * (-len(data) % 512) if regular else b"")


def make_tar(entries, end_blocks=True):
    """Join tar members into a tar. An entry is a tuple for tar_entry() or ready bytes.

    Without end blocks the tar is "cut", which is how Alpine writes the signature stream.
    """
    blocks = [entry if isinstance(entry, bytes) else tar_entry(*entry) for entry in entries]
    return b"".join(blocks) + (b"\0" * 1024 if end_blocks else b"")


def gz(data):
    """One complete gzip stream with a fixed header (equal input gives equal bytes)."""
    return gzip.compress(data, mtime=0)


def openssl_sign(private_key, data, digest="sha1"):
    """RSA signature over `data` with `digest`, made by /usr/bin/openssl (raw bytes)."""
    done = run_tool([OPENSSL, "dgst", f"-{digest}", "-sign", private_key], input=data)
    if done.returncode != 0 or not done.stdout:
        raise AssertionError(f"openssl dgst -sign failed: {done.stderr.decode('latin-1')}")
    return done.stdout


def complement_byte(data, position):
    """`data` with the byte at `position` replaced by its bitwise complement."""
    changed = bytearray(data)
    changed[position] ^= 0xFF
    return bytes(changed)


def make_index_archive(
    private_key,
    index_text,
    *,
    key_name=SIGNER_KEY_NAME,
    prefix=".SIGN.RSA.",
    digest="sha1",
    member_name=None,
    signature=None,
    signature_members=None,
    content_members=None,
    content_plain=None,
    description=None,
    cut_signature_tar=True,
    cut_content_tar=False,
):
    """Build a signed Index_Archive and return its parts.

    The result has `data` (the whole archive), `signature_stream`,
    `content_stream` (the Signed_Bytes), `signature`, `signature_plain` and
    `content_plain` (the inflated tars). Keywords break one thing at a time:
    `member_name` replaces the whole signature member name, `signature` the
    signature bytes (nothing is signed then), `signature_members` and
    `content_members` the tar members, `content_plain` the whole inflated
    content stream.
    """
    if isinstance(index_text, str):
        index_text = index_text.encode("utf-8")
    if content_plain is None:
        if content_members is None:
            if description is None:
                description = f"synthetic index {MARKER}".encode("ascii")
            content_members = [("DESCRIPTION", description), ("APKINDEX", index_text)]
        content_plain = make_tar(content_members, end_blocks=not cut_content_tar)
    content_stream = gz(content_plain)
    if signature is None:
        signature = openssl_sign(private_key, content_stream, digest)
    if signature_members is None:
        name = member_name if member_name is not None else prefix + key_name
        signature_members = [(name, signature)]
    signature_plain = make_tar(signature_members, end_blocks=not cut_signature_tar)
    signature_stream = gz(signature_plain)
    return types.SimpleNamespace(
        data=signature_stream + content_stream,
        signature_stream=signature_stream,
        content_stream=content_stream,
        signature=signature,
        signature_plain=signature_plain,
        content_plain=content_plain,
    )


class FakeOpenssl:
    """Stands in for subprocess.run inside `alpine`: plays openssl and records every run."""

    def __init__(self, returncode=0, stdout=b"Verified OK\n", stderr=b"", error=None, inspect=None):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.error = error  # an exception to raise instead of returning
        self.inspect = inspect  # called with (argv, kwargs) before the result is returned
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append(types.SimpleNamespace(argv=list(argv), kwargs=kwargs))
        if self.inspect is not None:
            self.inspect(list(argv), kwargs)
        if self.error is not None:
            raise self.error
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, self.stderr)


class IndexArchiveTestCase(HermeticTestCase):
    """Base class: a Key_Dir that holds the signer's public key, and archive helpers.

    Attributes after setUp: key_dir (holds SIGNER_KEY_NAME), private_key and
    public_key (the signer's, outside key_dir), index_text (the sample records).
    """

    repository = "main"

    def setUp(self):
        super().setUp()
        self.private_key, self.public_key = SIGNING_KEYS.pair("signer")
        self.key_dir = self.make_dir("keys")
        self.install_key(SIGNER_KEY_NAME)
        self.index_text = index_text_from_records(SAMPLE_RECORDS)

    def install_key(self, name, label="signer", directory=None):
        """Copy the public key of pair `label` to `<directory or key_dir>/<name>`."""
        public = SIGNING_KEYS.pair(label)[1]
        return write_file(os.path.join(directory or self.key_dir, name), read_file(public))

    def archive(self, index_text=None, **kwargs):
        """A signed archive of `index_text` (default: the sample records)."""
        text = self.index_text if index_text is None else index_text
        return make_index_archive(self.private_key, text, **kwargs)

    def verify(self, archive, key_dir=None, repository=None):
        data = getattr(archive, "data", archive)
        return alpine.verify_index(
            data,
            self.key_dir if key_dir is None else key_dir,
            self.repository if repository is None else repository,
        )

    def assert_index_refused(self, archive, expect=None, key_dir=None, repository=None):
        """verify_index raises VerificationError that names the repository; return its text."""
        repository = self.repository if repository is None else repository
        with self.assertRaises(alpine.VerificationError) as caught:
            self.verify(archive, key_dir=key_dir, repository=repository)
        text = str(caught.exception)
        self.assertTrue(text.isascii() and text.isprintable(), ascii(text))
        self.assertTrue(text.startswith(f"index of repository {repository}: "), text)
        if expect is not None:
            self.assertIn(expect, text)
        return text

    def fake_openssl(self, **kwargs):
        """Replace the subprocess module of `alpine` by a FakeOpenssl; return the fake."""
        fake = FakeOpenssl(**kwargs)
        self.patch_object(alpine, "subprocess", types.SimpleNamespace(run=fake))
        return fake


class IndexAcceptTests(IndexArchiveTestCase):
    """Positive controls: archives that must verify (requirement 7 criteria 1, 9 and 10)."""

    def test_index_valid_archive_is_verified_and_its_records_are_returned_in_file_order(self):
        records = self.verify(self.archive())
        self.assertIsInstance(records, list)
        self.assertTrue(all(type(record) is alpine.IndexRecord for record in records))
        self.assertEqual(records, list(SAMPLE_RECORDS))
        self.assertEqual(records, alpine.parse_index_text(self.index_text))

    def test_index_tars_with_and_without_end_blocks_are_accepted(self):
        for cut_signature in (True, False):
            for cut_content in (True, False):
                with self.subTest(cut_signature=cut_signature, cut_content=cut_content):
                    archive = self.archive(
                        cut_signature_tar=cut_signature, cut_content_tar=cut_content
                    )
                    self.assertEqual(self.verify(archive), list(SAMPLE_RECORDS))

    def test_index_content_stream_needs_only_an_apkindex_member(self):
        text = self.index_text.encode("ascii")
        variants = {
            "no DESCRIPTION": [("APKINDEX", text)],
            "extra members around": [
                ("before", b"x"), ("DESCRIPTION", b"d"), ("APKINDEX", text), ("after", b"y"),
            ],
        }
        for name, members in variants.items():
            with self.subTest(name):
                archive = self.archive(content_members=members)
                self.assertEqual(self.verify(archive), list(SAMPLE_RECORDS))

    def test_index_header_bytes_of_the_signature_stream_are_not_signed(self):
        archive = self.archive()
        changed = complement_byte(archive.data, 4)  # the gzip MTIME field of stream 1
        self.assertNotEqual(changed, archive.data)
        self.assertEqual(
            gzip.decompress(changed[: len(archive.signature_stream)]), archive.signature_plain
        )
        self.assertEqual(self.verify(changed), list(SAMPLE_RECORDS))


class IndexStructureTests(IndexArchiveTestCase):
    """The shape of an Index_Archive (requirements 7.1, 7.2, 21.8)."""

    def test_index_archive_with_fewer_than_two_gzip_streams_is_refused(self):
        archive = self.archive()
        cases = {
            "no bytes": (b"", "0 gzip stream"),
            "signature stream only": (archive.signature_stream, "1 gzip stream"),
            "content stream only": (archive.content_stream, "1 gzip stream"),
        }
        self.forbid_processes()
        for name, (data, expect) in cases.items():
            with self.subTest(name):
                self.assert_index_refused(data, expect=expect)

    def test_index_archive_with_three_gzip_streams_is_refused(self):
        archive = self.archive()
        cases = {
            "a third unrelated stream": archive.data + gz(b"third stream"),
            "the content stream twice": archive.data + archive.content_stream,
            "the signature stream twice": archive.signature_stream + archive.data,
        }
        self.forbid_processes()
        for name, data in cases.items():
            with self.subTest(name):
                self.assert_index_refused(data, expect="bytes after gzip stream 2")

    def test_index_archive_with_bytes_after_the_second_stream_is_refused(self):
        archive = self.archive()
        trailers = [b"\n", b"\0", b"\x1f\x8b", b"junk" * 100, b"\0" * 512]
        self.forbid_processes()
        for trailer in trailers:
            with self.subTest(trailer=trailer[:8]):
                self.assert_index_refused(
                    archive.data + trailer, expect="bytes after gzip stream 2"
                )

    def test_index_archive_cut_short_is_refused(self):
        archive = self.archive()
        total, first = len(archive.data), len(archive.signature_stream)
        lengths = [0, 1, 9, first - 1, first, first + 1, first + 10, total - 8, total - 1]
        self.forbid_processes()
        for length in lengths:
            with self.subTest(length=length):
                self.assert_index_refused(archive.data[:length])

    def test_index_archive_with_a_stream_that_does_not_inflate_is_refused(self):
        archive = self.archive()
        crc_position = len(archive.data) - 8  # first byte of the gzip CRC-32 trailer
        cases = {
            "stream 1 is text": (b"this is not gzip" + archive.content_stream, "gzip stream 1"),
            "stream 2 is text": (archive.signature_stream + b"this is not gzip", "gzip stream 2"),
            "stream 2 has a gzip header and a junk body": (
                archive.signature_stream + b"\x1f\x8b\x08\x00" + b"\xff" * 40,
                "gzip stream 2",
            ),
            "stream 2 is zlib, not gzip": (
                archive.signature_stream + zlib.compress(archive.content_plain),
                "gzip stream 2",
            ),
            "stream 2 is raw deflate": (
                archive.signature_stream + zlib.compress(archive.content_plain)[2:-4],
                "gzip stream 2",
            ),
            "stream 2 has a wrong CRC-32": (
                complement_byte(archive.data, crc_position),
                "gzip stream 2",
            ),
        }
        self.forbid_processes()
        for name, (data, expect) in cases.items():
            with self.subTest(name):
                self.assert_index_refused(data, expect=expect)

    def test_index_stream_that_inflates_past_the_cap_is_refused(self):
        text = self.index_text.encode("ascii")
        archive = self.archive(content_members=[("DESCRIPTION", b"D" * 8000), ("APKINDEX", text)])
        self.assertEqual(self.verify(archive), list(SAMPLE_RECORDS))  # control: under the real cap
        self.patch_object(alpine, "DECOMPRESS_CAP", 4096)
        self.forbid_processes()
        message = self.assert_index_refused(archive, expect="inflates to more than 4096")
        self.assertIn("gzip stream 2", message)

    def test_index_stream_that_inflates_to_exactly_the_cap_is_accepted(self):
        text = self.index_text.encode("ascii")
        archive = self.archive(content_members=[("DESCRIPTION", b"D" * 1536), ("APKINDEX", text)])
        self.assertEqual(len(archive.content_plain), 4096)  # the sample text fits one block
        self.patch_object(alpine, "DECOMPRESS_CAP", 4096)
        self.assertEqual(self.verify(archive), list(SAMPLE_RECORDS))
        self.patch_object(alpine, "DECOMPRESS_CAP", 4095)
        self.assert_index_refused(archive, expect="inflates to more than 4095")

    def test_index_inflation_never_goes_far_past_the_cap_in_memory(self):
        archive = self.archive(content_plain=b"\0" * (40 * 1024 * 1024))
        self.assertLess(len(archive.content_stream), 1024 * 1024)
        self.patch_object(alpine, "DECOMPRESS_CAP", 4096)
        self.forbid_processes()
        with PeakMemory() as memory:
            self.assert_index_refused(archive, expect="inflates to more than 4096")
        self.assertLess(memory.peak, MEMORY_LIMIT)

    def test_index_signature_stream_that_is_not_a_readable_tar_is_refused(self):
        good = self.archive()
        cases = {
            "text": gz(b"this is not a tar archive " * 40) + good.content_stream,
            "empty": gz(b"") + good.content_stream,
        }
        self.forbid_processes()
        for name, data in cases.items():
            with self.subTest(name):
                self.assert_index_refused(data, expect="not a readable tar")

    def test_index_content_stream_that_is_not_a_readable_tar_is_refused(self):
        for name, plain in (("text", b"not a tar archive " * 40), ("empty", b"")):
            with self.subTest(name):
                archive = self.archive(content_plain=plain)  # validly signed
                self.assert_index_refused(archive, expect="not a readable tar")

    def test_index_signature_stream_with_more_than_one_member_is_refused(self):
        good = self.archive()
        name = ".SIGN.RSA." + SIGNER_KEY_NAME
        archive = self.archive(signature_members=[(name, good.signature), ("second", b"x")])
        self.forbid_processes()
        self.assert_index_refused(archive, expect="more than 1 member")

    def test_index_signature_member_that_is_not_a_regular_file_is_refused(self):
        name = ".SIGN.RSA." + SIGNER_KEY_NAME
        kinds = {
            "symlink": (name, b"", tarfile.SYMTYPE, "target"),
            "directory": (name, b"", tarfile.DIRTYPE, ""),
        }
        archives = {
            label: self.archive(signature_members=[entry]) for label, entry in kinds.items()
        }
        self.forbid_processes()
        for label, archive in archives.items():
            with self.subTest(label):
                self.assert_index_refused(archive, expect="not a regular file")

    def test_index_content_stream_without_exactly_one_apkindex_member_is_refused(self):
        text = self.index_text.encode("ascii")
        cases = {
            "no APKINDEX": ([("DESCRIPTION", b"d")], "holds 0 members"),
            "two APKINDEX": ([("APKINDEX", text), ("APKINDEX", text)], "holds 2 members"),
            "name with ./": ([("./APKINDEX", text)], "holds 0 members"),
            "wrong case": ([("apkindex", text)], "holds 0 members"),
            "below a directory": ([("dir/APKINDEX", text)], "holds 0 members"),
        }
        for name, (members, expect) in cases.items():
            with self.subTest(name):
                archive = self.archive(content_members=members)  # validly signed
                self.assert_index_refused(archive, expect=expect)

    def test_index_apkindex_member_that_is_not_a_regular_file_is_refused(self):
        kinds = {
            "symlink": ("APKINDEX", b"", tarfile.SYMTYPE, "elsewhere"),
            "directory": ("APKINDEX", b"", tarfile.DIRTYPE, ""),
        }
        for label, entry in kinds.items():
            with self.subTest(label):
                archive = self.archive(content_members=[entry])  # validly signed
                self.assert_index_refused(archive, expect="not a regular file")


class IndexSignatureTests(IndexArchiveTestCase):
    """What the signature covers and which key checks it (requirements 7.6, 7.7, 21.3, 21.4)."""

    def test_index_changed_header_byte_of_the_content_stream_breaks_the_signature(self):
        archive = self.archive()
        self.assertEqual(self.verify(archive), list(SAMPLE_RECORDS))  # control
        start = len(archive.signature_stream)
        changed = complement_byte(archive.data, start + 4)  # the gzip MTIME field of stream 2
        # The stream still inflates to the same bytes, so only the signature can notice.
        self.assertEqual(gzip.decompress(changed[start:]), archive.content_plain)
        self.assert_index_refused(changed, expect="signature check failed")

    def test_index_content_stream_replaced_by_another_valid_stream_is_refused(self):
        archive = self.archive()
        other = self.archive(index_text_from_records(SAMPLE_RECORDS[:1]))
        self.assertEqual(self.verify(other), list(SAMPLE_RECORDS[:1]))  # control
        swapped = archive.signature_stream + other.content_stream
        self.assert_index_refused(swapped, expect="signature check failed")

    def test_index_changed_signature_byte_is_refused(self):
        good = self.archive()
        for position in (0, len(good.signature) // 2, len(good.signature) - 1):
            with self.subTest(position=position):
                archive = self.archive(signature=complement_byte(good.signature, position))
                self.assertEqual(archive.content_stream, good.content_stream)
                self.assert_index_refused(archive, expect="signature check failed")

    def test_index_signature_made_with_another_key_is_refused(self):
        other_private, _ = SIGNING_KEYS.pair("other")
        archive = make_index_archive(other_private, self.index_text)
        self.assert_index_refused(archive, expect="signature check failed")
        # Control: the other key is accepted when the archive names it.
        self.install_key("other-0002.rsa.pub", label="other")
        named = make_index_archive(other_private, self.index_text, key_name="other-0002.rsa.pub")
        self.assertEqual(self.verify(named), list(SAMPLE_RECORDS))

    def test_index_key_file_that_holds_no_key_is_refused(self):
        write_file(os.path.join(self.key_dir, "broken-0003.rsa.pub"), b"not a key\n")
        archive = self.archive(key_name="broken-0003.rsa.pub")
        self.assert_index_refused(archive, expect="signature check failed")

    def test_index_empty_or_oversize_signature_is_refused(self):
        limit = alpine.SIGNATURE_MAX_BYTES
        self.forbid_processes()
        for name, signature in (("empty", b""), ("over the limit", b"\x01" * (limit + 1))):
            with self.subTest(name):
                self.assert_index_refused(
                    self.archive(signature=signature), expect="empty or larger than"
                )

    def test_index_unknown_key_is_refused_by_name_before_openssl_runs(self):
        archive = self.archive(key_name="unknown-0004.rsa.pub")
        before = snapshot_tree(self.key_dir)
        self.forbid_processes()
        message = self.assert_index_refused(archive, expect="unknown-0004.rsa.pub")
        self.assertIn("unknown signing key", message)
        self.assertEqual(snapshot_tree(self.key_dir), before)

    def test_index_key_that_is_a_symlink_is_refused(self):
        target = os.path.join(self.key_dir, SIGNER_KEY_NAME)
        os.symlink(target, os.path.join(self.key_dir, "link-0005.rsa.pub"))
        os.symlink(self.path("missing"), os.path.join(self.key_dir, "dangling-0006.rsa.pub"))
        self.assertEqual(self.verify(self.archive()), list(SAMPLE_RECORDS))  # control: target works
        archives = {
            name: self.archive(key_name=name)
            for name in ("link-0005.rsa.pub", "dangling-0006.rsa.pub")
        }
        self.forbid_processes()
        for name, archive in archives.items():
            with self.subTest(name):
                message = self.assert_index_refused(archive, expect=name)
                self.assertIn("symlink", message)

    def test_index_key_that_is_a_directory_or_a_fifo_is_refused(self):
        os.mkdir(os.path.join(self.key_dir, "dir-0007.rsa.pub"))
        os.mkfifo(os.path.join(self.key_dir, "fifo-0008.rsa.pub"))
        archives = {
            name: self.archive(key_name=name) for name in ("dir-0007.rsa.pub", "fifo-0008.rsa.pub")
        }
        self.forbid_processes()
        with time_limit(20):  # a FIFO that was read would hang
            for name, archive in archives.items():
                with self.subTest(name):
                    self.assert_index_refused(archive, expect="not a regular file")


class IndexDigestTests(IndexArchiveTestCase):
    """The digest follows the member name prefix (requirements 7.3, 21.9)."""

    def test_index_sha256_signature_under_the_rsa256_prefix_is_accepted(self):
        archive = self.archive(prefix=".SIGN.RSA256.", digest="sha256")
        self.assertEqual(self.verify(archive), list(SAMPLE_RECORDS))

    def test_index_sha1_signature_under_the_rsa256_prefix_is_refused(self):
        archive = self.archive(prefix=".SIGN.RSA256.", digest="sha1")
        self.assert_index_refused(archive, expect="signature check failed")
        # Control: the same signature bytes are accepted under the SHA-1 prefix.
        self.assertEqual(self.verify(self.archive(prefix=".SIGN.RSA.", digest="sha1")),
                         list(SAMPLE_RECORDS))

    def test_index_sha256_signature_under_the_rsa_prefix_is_refused(self):
        archive = self.archive(prefix=".SIGN.RSA.", digest="sha256")
        self.assert_index_refused(archive, expect="signature check failed")

    def test_index_unsupported_signature_prefixes_are_refused(self):
        name = SIGNER_KEY_NAME
        cases = {
            "DSA": dict(prefix=".SIGN.DSA.", digest="sha1"),
            "RSA512": dict(prefix=".SIGN.RSA512.", digest="sha512"),
            "RSA384": dict(prefix=".SIGN.RSA384.", digest="sha384"),
            "ECDSA": dict(prefix=".SIGN.ECDSA.", digest="sha256"),
            "lower case": dict(prefix=".sign.rsa.", digest="sha1"),
            "no prefix": dict(prefix="", digest="sha1"),
            "no dot after RSA": dict(prefix=".SIGN.RSA", digest="sha1"),
            "leading ./": dict(member_name="./.SIGN.RSA." + name, digest="sha1"),
        }
        archives = {label: self.archive(**kwargs) for label, kwargs in cases.items()}
        self.forbid_processes()
        for label, archive in archives.items():
            with self.subTest(label):
                message = self.assert_index_refused(archive, expect="unsupported type")
                self.assertNotIn(MARKER, message)


class IndexKeyNameTests(IndexArchiveTestCase):
    """The Key_Name is untrusted text (requirements 7.4, 7.5, 21.5)."""

    def key_name_forms(self):
        """(label, Key_Name, path the name spells below or beside Key_Dir or None)."""
        outside = self.make_dir("outside")
        return [
            ("slash", "a/b.pub", os.path.join(self.key_dir, "a", "b.pub")),
            ("parent", "../k.pub", os.path.normpath(os.path.join(self.key_dir, "..", "k.pub"))),
            ("absolute", f"{outside}/k.pub", os.path.join(outside, "k.pub")),
            ("absolute literal", "/abs/k.pub", None),  # nothing can be created at /abs
            ("backslash", "a\\b.pub", os.path.join(self.key_dir, "a\\b.pub")),
            ("hidden", ".hidden.pub", os.path.join(self.key_dir, ".hidden.pub")),
        ]

    def test_index_key_name_with_a_path_separator_is_refused_even_when_a_matching_key_is_there(
        self,
    ):
        pem = read_file(self.public_key)
        built = []
        for label, name, spelled in self.key_name_forms():
            if spelled is not None:
                write_file(spelled, pem)
            built.append((label, spelled, self.archive(key_name=name)))
        opened = []
        real_open = os.open

        def recording_open(path, *args, **kwargs):
            opened.append(os.path.normpath(os.fsdecode(path)))
            return real_open(path, *args, **kwargs)

        self.patch_object(os, "open", recording_open)
        self.forbid_processes()  # openssl would verify with the key at the spelled path
        for label, spelled, archive in built:
            with self.subTest(label):
                self.assert_index_refused(archive, expect="key name")
        spelled_paths = {os.path.normpath(path) for _, path, _ in built if path}
        self.assertEqual([path for path in opened if path in spelled_paths], [])

    def test_index_key_at_each_spelled_path_does_match_the_signature(self):
        """Vacuity check for the test above: those keys verify, so only the name is wrong."""
        pem = read_file(self.public_key)
        for label, name, spelled in self.key_name_forms():
            if spelled is None:
                continue
            with self.subTest(label):
                archive = self.archive(key_name=name)
                write_file(spelled, pem)
                signature = write_file(self.path("signatures", label), archive.signature)
                done = run_tool(
                    [OPENSSL, "dgst", "-sha1", "-verify", spelled, "-signature", signature],
                    input=archive.content_stream,
                )
                self.assertEqual((done.returncode, done.stdout), (0, b"Verified OK\n"))
        # And the same key under a valid name inside Key_Dir verifies through the module.
        self.assertEqual(self.verify(self.archive()), list(SAMPLE_RECORDS))

    def test_index_key_name_outside_the_name_pattern_is_refused(self):
        names = [
            "", "k", ".pub", "pub", "k.PUB", "k.pub.txt", "k.pub ", "k .pub", "k.pub\n",
            "\u00e9.pub", "k\u00e9.pub", ".hidden.pub",
        ]
        for name in names:
            if name:
                self.install_key(name)  # a matching key exists under the name, inside Key_Dir
        archives = [(name, self.archive(key_name=name)) for name in names]
        self.forbid_processes()
        for name, archive in archives:
            with self.subTest(name=ascii(name)):
                self.assert_index_refused(archive, expect="key name")

    def test_index_key_name_of_256_bytes_is_refused_and_255_bytes_is_accepted(self):
        accepted = "k" * 251 + ".pub"
        refused = "k" * 252 + ".pub"
        self.assertEqual((len(accepted), len(refused)), (255, 256))
        self.install_key(accepted)
        self.assertEqual(self.verify(self.archive(key_name=accepted)), list(SAMPLE_RECORDS))
        archive = self.archive(key_name=refused)
        self.forbid_processes()
        self.assert_index_refused(archive, expect="key name")


def signature_key_name(archive, prefix=".SIGN.RSA."):
    """The Key_Name in the one member of the signature stream, as a tar reader returns it.

    tarfile cuts a name at its first NUL byte, so this can differ from the name
    that was written. The property test compares against this value.
    """
    with tarfile.open(fileobj=io.BytesIO(archive.signature_plain), mode="r:") as reader:
        name = reader.getmembers()[0].name
    assert name.startswith(prefix), name
    return name[len(prefix):]


class KeyNamePathSafetyPropertyTests(IndexArchiveTestCase):
    """Property 2: Key_Name path safety (requirements 7.4 and 7.5).

    **Validates: Requirements 7.4, 7.5**

    Each case spells a Key_Name (valid names, traversal forms, separators, NUL,
    leading dots, over-long names) and puts a public key that matches the
    signature at the path that the name spells. The module must reject the name
    without opening that file, or accept it and open only `Key_Dir/<name>`.
    """

    SEED = 0x9115_0002
    CASES = 300  # requirement 22 criterion 7: at least 200 when none is named

    # The pattern of requirement 7 criterion 4, written out here on purpose: the
    # oracle must not be the module's own pattern.
    ORACLE = re.compile(r"[A-Za-z0-9@_+-][A-Za-z0-9@._+-]*[.]pub", re.ASCII)

    VALID_FIRST = string.ascii_letters + string.digits + "@_+-"
    VALID_REST = string.ascii_letters + string.digits + "@._+-"

    def setUp(self):
        super().setUp()
        self.outside = self.make_dir("outside-of-every-key-dir")
        self.base = self.archive()  # signed once: the signature covers only the content stream

    # -- generator -------------------------------------------------------------

    def _valid_name(self, rng, length=None):
        length = rng.randrange(0, 12) if length is None else length
        return (
            rng.choice(self.VALID_FIRST)
            + "".join(rng.choice(self.VALID_REST) for _ in range(length))
            + ".pub"
        )

    def _random_key_name(self, rng):
        """One Key_Name from a mix of valid names and every form that must be refused."""
        valid = self._valid_name(rng)
        kind = rng.randrange(14)
        if kind <= 2:
            return valid
        if kind == 3:  # up to two parent components
            return "../" * rng.randrange(1, 3) + valid
        if kind == 4:  # a subdirectory, possibly with `./` or a second level
            return rng.choice(["a/", "./", "a/b/", "a//"]) + valid
        if kind == 5:  # an absolute path outside every Key_Dir
            return f"{self.outside}/{valid}"
        if kind == 6:  # a literal absolute path that no test can create
            return "/" + valid
        if kind == 7:  # a backslash in the name or as a separator
            return valid[: len(valid) // 2] + "\\" + valid[len(valid) // 2 :]
        if kind == 8:  # a NUL byte; the tar reader cuts the name there
            return valid[:-4] + rng.choice([".pub\x00../x.pub", "\x00.pub", ".pub\x00"])
        if kind == 9:  # a leading dot
            return "." + valid
        if kind == 10:  # over-long: around the 255 byte limit
            return "k" * rng.randrange(248, 300) + ".pub"
        if kind == 11:  # a character outside the pattern in a valid name
            bad = rng.choice(["\n", " ", "\t", "é", "*", "$", ";", "\r", "%2f"])
            at = rng.randrange(0, len(valid) - 3)
            return valid[:at] + bad + valid[at:]
        if kind == 12:  # the extension is wrong or missing
            return rng.choice([valid[:-4], valid[:-4] + ".PUB", valid + ".txt", valid + " ", ".pub"])
        return rng.choice(["", ".", "..", "../", "./", "/", "..pub", "../..", "...pub", "a/.."])

    # -- one case --------------------------------------------------------------

    def _place_key(self, key_dir, name):
        """Put the matching public key at the path `name` spells; return that path or None."""
        if not name or "\x00" in name:
            return None  # nothing can be created at such a path
        spelled = os.path.normpath(os.path.join(key_dir, name))
        try:
            write_file(spelled, read_file(self.public_key))
        except OSError:
            return None  # a directory, or a name the file system cannot hold
        return spelled

    def _run_case(self, case):
        index, name = case
        case_dir = self.make_dir(f"case-{index}")
        key_dir = os.path.join(case_dir, "keys")
        os.makedirs(key_dir)
        archive = make_index_archive(
            self.private_key,
            self.index_text,
            signature=self.base.signature,
            member_name=".SIGN.RSA." + name,
        )
        read_back = signature_key_name(archive)  # what the module will see
        accepted = (
            self.ORACLE.fullmatch(read_back) is not None
            and len(read_back.encode("utf-8")) <= 255
        )
        spelled = self._place_key(key_dir, read_back)
        inside = os.path.join(key_dir, read_back)
        if accepted:
            self.assertEqual(spelled, inside)  # the one place a valid name may be read

        opened, verify_args = [], []
        real_open, real_run = os.open, subprocess.run

        def recording_open(path, *args, **kwargs):
            opened.append(os.path.normpath(os.fsdecode(path)))
            return real_open(path, *args, **kwargs)

        def recording_run(argv, **kwargs):
            verify_args.append(list(argv))
            return real_run(argv, **kwargs)

        with mock.patch.object(os, "open", recording_open), mock.patch.object(
            alpine, "subprocess", types.SimpleNamespace(run=recording_run)
        ):
            if accepted:
                records = alpine.verify_index(archive.data, key_dir, "main")
                self.assertEqual(records, list(SAMPLE_RECORDS))
            else:
                with self.assertRaises(alpine.VerificationError):
                    alpine.verify_index(archive.data, key_dir, "main")

        root = self.root
        touched = [path for path in opened if path == root or path.startswith(root + os.sep)]
        if accepted:
            self.assertEqual(touched, [os.path.normpath(inside)])
            self.assertEqual(len(verify_args), 1)
            self.assertEqual(verify_args[0][verify_args[0].index("-verify") + 1], inside)
        else:
            self.assertEqual(touched, [], "a file below the Temp_Dir was opened")
            self.assertEqual(verify_args, [], "openssl ran for a refused Key_Name")
        return accepted, spelled is not None

    # Feature: guest-image, Property 2: Key_Name path safety
    def test_key_name_path_safety_property(self):
        outcomes = []
        counter = iter(range(1, self.CASES + 1))

        def make_case(rng):
            return next(counter), self._random_key_name(rng)

        def check(case):
            outcomes.append(self._run_case(case))

        self._for_all(self.SEED, self.CASES, make_case, check)
        accepted = sum(1 for ok, _ in outcomes if ok)
        placed = sum(1 for ok, was_placed in outcomes if was_placed and not ok)
        self.assertGreater(accepted, 20, "too few valid names: the property is vacuous")
        self.assertGreater(placed, 100, "too few refused names with a key at the spelled path")

    def test_key_name_path_safety_generator_covers_the_forms(self):
        rng = random.Random(self.SEED)
        names = [self._random_key_name(rng) for _ in range(self.CASES)]
        checks = {
            "valid": lambda n: self.ORACLE.fullmatch(n) is not None and len(n) <= 255,
            "parent": lambda n: n.startswith("../"),
            "subdirectory": lambda n: "/" in n and not n.startswith(("/", "../")),
            "absolute": lambda n: n.startswith("/"),
            "backslash": lambda n: "\\" in n,
            "NUL": lambda n: "\x00" in n,
            "leading dot": lambda n: n.startswith(".") and n not in (".", ".."),
            "over-long": lambda n: len(n) > 255,
            "empty": lambda n: n == "",
        }
        for label, test in checks.items():
            with self.subTest(label):
                self.assertTrue(any(test(name) for name in names), label)

    def test_key_name_matching_key_at_each_generated_spelled_path_verifies_the_signature(self):
        """Vacuity check: the key that the property places does match the signature."""
        rng = random.Random(self.SEED + 1)
        checked = 0
        for index in range(60):
            name = self._random_key_name(rng)
            if "\x00" in name or not name:
                continue
            key_dir = self.make_dir(f"vacuity-{index}", "keys")
            spelled = self._place_key(key_dir, name)
            if spelled is None:
                continue
            signature = write_file(self.path(f"vacuity-{index}", "sig"), self.base.signature)
            done = run_tool(
                [OPENSSL, "dgst", "-sha1", "-verify", spelled, "-signature", signature],
                input=self.base.content_stream,
            )
            self.assertEqual((done.returncode, done.stdout), (0, b"Verified OK\n"), ascii(name))
            checked += 1
        self.assertGreater(checked, 20)

    def test_key_name_with_a_nul_byte_is_refused_by_the_validators(self):
        for name in ["good.pub\x00", "good.pub\x00../x.pub", "\x00good.pub", "a\x00b.pub", "k.pub\x00.pub"]:
            with self.subTest(name=ascii(name)):
                self.assertFalse(alpine.is_valid_key_name(name))
                with self.assertRaises(alpine.VerificationError):
                    alpine._signature_kind(".SIGN.RSA." + name)


class IndexTamperPropertyTests(IndexArchiveTestCase):
    """Properties 3, 4 and 5: tamper and truncation of an Index_Archive (requirement 7).

    **Validates: Requirements 7.11, 7.12, 7.13**

    The archive is small on purpose (one record, a one-byte DESCRIPTION), so
    every byte position and every prefix length can be tried. These properties
    need no random draw: each case is one position.
    """

    def setUp(self):
        super().setUp()
        self.records = [SAMPLE_RECORDS[0]]
        self.small = self.archive(
            index_text_from_records(self.records), description=b"d"
        )
        self.split = len(self.small.signature_stream)
        self.assertEqual(
            self.small.data, self.small.signature_stream + self.small.content_stream
        )
        self.assertEqual(self.verify(self.small), self.records)  # the positive control

    # Feature: guest-image, Property 3: Index content-stream tamper
    def test_index_content_stream_tamper_property(self):
        data = self.small.data
        positions = range(self.split, len(data))
        self.assertGreater(len(positions), 100)
        for position in positions:
            changed = complement_byte(data, position)
            self.assertNotEqual(changed, data)
            try:
                records = self.verify(changed)
            except alpine.VerificationError as exc:
                self.assertIn("repository main", str(exc))
                continue
            self.fail(
                f"byte {position} of the content stream (offset {position - self.split}) "
                f"was complemented and the archive verified: {records!r}"
            )

    # Feature: guest-image, Property 4: Index signature-stream tamper
    def test_index_signature_stream_tamper_property(self):
        data = self.small.data
        rejected = unchanged = 0
        for position in range(self.split):
            changed = complement_byte(data, position)
            self.assertNotEqual(changed, data)
            try:
                records = self.verify(changed)
            except alpine.VerificationError:
                rejected += 1
                continue
            self.assertEqual(
                records,
                self.records,
                f"byte {position} of the signature stream changed the records",
            )
            unchanged += 1
        # Not vacuous: some bytes are unsigned header fields (the gzip MTIME, tar
        # fields that nothing reads), and the key name and the signature are signed.
        self.assertGreater(rejected, 100)
        self.assertGreater(unchanged, 0)

    # Feature: guest-image, Property 5: Index truncation
    def test_index_truncation_property(self):
        data = self.small.data
        for length in range(len(data)):
            with self.assertRaises(alpine.VerificationError, msg=f"prefix of {length} bytes"):
                self.verify(data[:length])
        self.assertEqual(self.verify(data), self.records)  # the whole archive is the control

    def test_index_tamper_properties_need_the_real_signature_check(self):
        """Vacuity check: with openssl replaced by a yes-man, a content tamper can verify."""
        data = self.small.data
        self.fake_openssl()  # always "Verified OK"
        accepted = 0
        for position in range(self.split, len(data)):
            try:
                self.verify(complement_byte(data, position))
            except alpine.VerificationError:
                continue
            accepted += 1
        self.assertGreater(accepted, 0, "no tampered byte survives: the property proves nothing")


def print_index_text(records):
    """The Test_Suite's Index_Text serializer (requirement 8 criterion 7).

    One `X:value` line per field in the order C, P, V, A, S, D, p, k; a record
    with no D, p or S field and a k of 0 leaves those lines out, which is how the
    parser reads their absence. Records are separated by one empty line and the
    text ends with a newline. No records give the empty text.
    """
    blocks = []
    for record in records:
        lines = [f"C:{record.C}", f"P:{record.P}", f"V:{record.V}", f"A:{record.A}"]
        if record.S is not None:
            lines.append(f"S:{record.S}")
        if record.D:
            lines.append("D:" + " ".join(record.D))
        if record.p:
            lines.append("p:" + " ".join(record.p))
        if record.k:
            lines.append(f"k:{record.k}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n" if blocks else ""


class IndexRecordRoundTripPropertyTests(HermeticTestCase):
    """Property 6: Index record round trip (requirement 8 criterion 7).

    **Validates: Requirements 8.7**
    """

    SEED = 0x9115_0006
    CASES = 300

    NAME_FIRST = string.ascii_letters + string.digits
    NAME_REST = string.ascii_letters + string.digits + "._+-"
    BASE64 = string.ascii_letters + string.digits + "+/"
    TOKEN_CHARS = string.ascii_letters + string.digits + "._+-:=<>~!/@$%&*(),;?[]{}|^#é中"

    def setUp(self):
        super().setUp()
        self.forbid_processes()  # parsing and printing start no process

    def _name(self, rng):
        length = rng.choice([0, 1, 2, 5, 12, 40, 254])
        return rng.choice(self.NAME_FIRST) + "".join(
            rng.choice(self.NAME_REST) for _ in range(length)
        )

    def _checksum(self, rng):
        return "Q1" + "".join(rng.choice(self.BASE64) for _ in range(27)) + "="

    def _tokens(self, rng):
        return tuple(
            "".join(rng.choice(self.TOKEN_CHARS) for _ in range(rng.randrange(1, 14)))
            for _ in range(rng.choice([0, 0, 1, 2, 5]))
        )

    def _record(self, rng):
        size = rng.choice([None, None, 0, rng.randrange(1, 10**6), 10**18 - 1])
        return alpine.IndexRecord(
            P=self._name(rng),
            V=self._name(rng),
            A=rng.choice(["aarch64", "noarch"]),
            C=self._checksum(rng),
            D=self._tokens(rng),
            p=self._tokens(rng),
            k=rng.choice([0, 0, 1, rng.randrange(0, 65_536), 65_535]),
            S=size,
        )

    def _records(self, rng):
        return [self._record(rng) for _ in range(rng.choice([0, 1, 2, 3, 6, 10]))]

    def _check_round_trip(self, records):
        text = print_index_text(records)
        parsed = alpine.parse_index_text(text)
        self.assertEqual(parsed, records, "parsing the printed text changed a record")
        self.assertEqual(
            print_index_text(parsed), text, "printing the parsed records changed the text"
        )

    # Feature: guest-image, Property 6: Index record round trip
    def test_index_record_round_trip_property(self):
        self._for_all(self.SEED, self.CASES, self._records, self._check_round_trip)

    def test_index_record_round_trip_generator_covers_the_record_space(self):
        rng = random.Random(self.SEED)
        records = [record for _ in range(self.CASES) for record in self._records(rng)]
        self.assertGreater(len(records), self.CASES)
        self.assertTrue(
            any(not self._records(random.Random(seed)) for seed in range(40)), "the empty list"
        )
        self.assertEqual({r.A for r in records}, {"aarch64", "noarch"})
        self.assertTrue(any(r.S is None for r in records))
        self.assertTrue(any(r.S == 0 for r in records))
        self.assertTrue(any(r.S == 10**18 - 1 for r in records))
        self.assertTrue(any(r.k == 0 for r in records))
        self.assertTrue(any(r.k == 65_535 for r in records))
        self.assertTrue(any(r.D for r in records) and any(not r.D for r in records))
        self.assertTrue(any(r.p for r in records) and any(not r.p for r in records))
        self.assertTrue(any(len(r.P) > 200 for r in records))
        self.assertTrue(any(not r.P.isascii() for r in records) or any(
            not token.isascii() for r in records for token in r.D + r.p))
        self.assertGreater(len({r.C for r in records}), len(records) // 2)

    def test_index_record_round_trip_printer_output_is_the_text_the_parser_reads(self):
        """The printer is not the parser run backwards: its text has the documented layout."""
        record = alpine.IndexRecord(
            P="a", V="1", A="noarch", C=fake_checksum("a"), D=("x", "y=1"), p=("cmd:a",), k=3, S=9
        )
        other = alpine.IndexRecord(P="b", V="2", A="aarch64", C=fake_checksum("b"))
        text = print_index_text([record, other])
        self.assertEqual(
            text,
            f"C:{record.C}\nP:a\nV:1\nA:noarch\nS:9\nD:x y=1\np:cmd:a\nk:3\n\n"
            f"C:{other.C}\nP:b\nV:2\nA:aarch64\n",
        )
        self.assertEqual(print_index_text([]), "")


class IndexOpensslTests(IndexArchiveTestCase):
    """How openssl is run and what is accepted from it (requirements 7.7 to 7.10)."""

    def test_index_openssl_runs_with_the_exact_argument_list_and_the_signed_bytes_on_stdin(self):
        sha1 = self.archive()
        sha256 = self.archive(prefix=".SIGN.RSA256.", digest="sha256")
        fake = self.fake_openssl()
        self.assertEqual(self.verify(sha1), list(SAMPLE_RECORDS))
        self.assertEqual(self.verify(sha256), list(SAMPLE_RECORDS))
        self.assertEqual(len(fake.calls), 2)
        key_path = os.path.join(self.key_dir, SIGNER_KEY_NAME)
        for call, digest, archive in zip(fake.calls, ("sha1", "sha256"), (sha1, sha256)):
            with self.subTest(digest=digest):
                signature_path = call.argv[-1]
                self.assertEqual(
                    call.argv,
                    [alpine.OPENSSL, "dgst", f"-{digest}", "-verify", key_path,
                     "-signature", signature_path],
                )
                self.assertEqual(call.kwargs["input"], archive.content_stream)
                self.assertIs(call.kwargs.get("capture_output"), True)
                self.assertFalse(call.kwargs.get("shell", False))

    def test_index_openssl_result_other_than_exit_0_and_exactly_verified_ok_is_refused(self):
        archive = self.archive()
        fake = self.fake_openssl()
        self.assertEqual(self.verify(archive), list(SAMPLE_RECORDS))  # control: the exact text
        cases = [
            (0, b""), (0, b"Verified OK"), (0, b"Verified OK\r\n"), (0, b"Verified OK\n\n"),
            (0, b"Verified OK\nVerified OK\n"), (0, b" Verified OK\n"), (0, b"verified ok\n"),
            (0, b"Verification Failure\n"), (1, b"Verified OK\n"), (1, b""),
            (2, b"Verified OK\n"), (-9, b"Verified OK\n"),
        ]
        for returncode, stdout in cases:
            with self.subTest(returncode=returncode, stdout=stdout):
                fake.returncode, fake.stdout = returncode, stdout
                self.assert_index_refused(archive, expect="signature check failed")

    def test_index_openssl_that_cannot_run_raises_oserror_and_leaves_no_temp_files(self):
        archive = self.archive()
        temp_root = self.make_dir("system-tmp")
        self.patch_object(tempfile, "tempdir", temp_root)
        self.patch_object(alpine, "OPENSSL", self.path("no-such-openssl"))
        with self.assertRaises(OSError) as caught:
            self.verify(archive)
        self.assertNotIsInstance(caught.exception, alpine.VerificationError)
        self.assertEqual(os.listdir(temp_root), [])

    def test_index_signature_is_kept_in_a_private_file_in_a_private_directory(self):
        archive = self.archive()
        temp_root = self.make_dir("system-tmp")
        self.patch_object(tempfile, "tempdir", temp_root)
        previous = os.umask(0)  # a permissive umask must not weaken the modes
        self.addCleanup(os.umask, previous)
        seen = {}

        def inspect(argv, kwargs):
            path = argv[argv.index("-signature") + 1]
            directory = os.path.dirname(path)
            seen.update(
                directory=directory,
                parent=os.path.dirname(directory),
                file_mode=stat.S_IMODE(os.stat(path).st_mode),
                dir_mode=stat.S_IMODE(os.stat(directory).st_mode),
                is_regular=stat.S_ISREG(os.lstat(path).st_mode),
                content=read_file(path),
            )

        self.fake_openssl(inspect=inspect)
        self.assertEqual(self.verify(archive), list(SAMPLE_RECORDS))
        self.assertEqual(seen["file_mode"], 0o600)
        self.assertEqual(seen["dir_mode"], 0o700)
        self.assertTrue(seen["is_regular"])
        self.assertEqual(seen["parent"], temp_root)
        self.assertEqual(seen["content"], archive.signature)
        self.assertEqual(os.listdir(temp_root), [])

    def test_index_signature_file_and_directory_are_removed_on_success_and_on_every_error_path(
        self,
    ):
        good = self.archive()
        bad = self.archive(signature=complement_byte(good.signature, 0))
        temp_root = self.make_dir("system-tmp")
        self.patch_object(tempfile, "tempdir", temp_root)
        self.assertEqual(self.verify(good), list(SAMPLE_RECORDS))
        self.assertEqual(os.listdir(temp_root), [], "after a successful check")
        self.assert_index_refused(bad, expect="signature check failed")
        self.assertEqual(os.listdir(temp_root), [], "after a failed check")
        fake = self.fake_openssl(error=RuntimeError("openssl crashed"))
        with self.assertRaises(RuntimeError):
            self.verify(good)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(os.listdir(temp_root), [], "after an exception from the run")
        fake.error = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.verify(good)
        self.assertEqual(os.listdir(temp_root), [], "after an interrupt")

    def test_index_text_is_not_read_or_parsed_before_the_signature_check(self):
        bad_text = "this line is not an index record\n"
        good = self.archive(bad_text)
        bad = self.archive(bad_text, signature=complement_byte(good.signature, 0))
        reader = self.patch_object(alpine, "_read_tar_entries", wraps=alpine._read_tar_entries)
        parser = self.patch_object(alpine, "parse_index_text", wraps=alpine.parse_index_text)
        message = self.assert_index_refused(bad, expect="signature check failed")
        self.assertNotIn("index record", message)
        self.assertEqual(reader.call_count, 1)  # only the signature stream was read
        self.assertEqual(parser.call_count, 0)
        # Control: with a good signature the same text is read and parsed, and then refused.
        reader.reset_mock()
        message = self.assert_index_refused(good, expect="index record 1")
        self.assertEqual(reader.call_count, 2)
        self.assertEqual(parser.call_count, 1)

    def test_index_signature_failure_names_the_repository_and_holds_no_archive_bytes(self):
        good = self.archive()
        bad_signature = self.archive(signature=complement_byte(good.signature, 3))
        cases = {
            "bad signature": bad_signature,
            "unknown key": self.archive(key_name="unknown-0009.rsa.pub"),
            "unsupported prefix": self.archive(prefix=".SIGN.DSA."),
            "one stream": good.signature_stream,
            "bytes after": good.data + b"trailing " + MARKER.encode("ascii"),
        }
        for name, archive in cases.items():
            with self.subTest(name):
                message = self.assert_index_refused(archive, repository="community")
                self.assertIn("repository community", message)
                self.assertNotIn(MARKER, message)
                self.assertNotIn("busybox", message)
                self.assertNotIn(ascii(good.signature[:6])[2:-1], message)

    def test_index_error_after_a_good_signature_still_names_the_repository(self):
        cases = {
            "invalid UTF-8": (b"C:" + b"\xff\xfe" + b"\n", "not valid UTF-8"),
            "record without a package name": (
                f"C:{fake_checksum('x')}\nV:1\nA:aarch64\n\n".encode("ascii"), "index record 1",
            ),
        }
        for name, (text, expect) in cases.items():
            with self.subTest(name):
                self.assert_index_refused(
                    self.archive(text), expect=expect, repository="community"
                )


def record_lines(**fields):
    """The lines of one valid record. A keyword replaces a field; None drops it."""
    values = {"C": fake_checksum("record"), "P": "pkg", "V": "1.2.3-r0", "A": "aarch64"}
    values.update(fields)
    return [f"{letter}:{value}" for letter, value in values.items() if value is not None]


def text_of(*records):
    """Index_Text from lists of lines: records are separated by one empty line."""
    return "\n\n".join("\n".join(lines) for lines in records) + "\n"


class IndexParseTests(HermeticTestCase):
    """parse_index_text (requirement 8 criteria 1 to 5, 21.12 not involved)."""

    def setUp(self):
        super().setUp()
        self.forbid_processes()  # parsing starts no process

    def assert_parse_refused(self, text, *expect):
        with self.assertRaises(alpine.VerificationError) as caught:
            alpine.parse_index_text(text)
        message = str(caught.exception)
        self.assertTrue(message.isascii() and message.isprintable(), ascii(message))
        for part in expect:
            self.assertIn(part, message)
        return message

    def parse_one(self, **fields):
        (record,) = alpine.parse_index_text(text_of(record_lines(**fields)))
        return record

    # -- criterion 1 --------------------------------------------------------

    def test_parse_index_text_returns_the_records_in_file_order(self):
        text = index_text_from_records(SAMPLE_RECORDS)
        self.assertEqual(alpine.parse_index_text(text), list(SAMPLE_RECORDS))
        self.assertEqual(alpine.parse_index_text(text.encode("utf-8")), list(SAMPLE_RECORDS))
        reversed_records = list(reversed(SAMPLE_RECORDS))
        self.assertEqual(
            alpine.parse_index_text(index_text_from_records(reversed_records)), reversed_records
        )

    def test_parse_index_text_tolerates_empty_lines_at_the_ends_and_between_records(self):
        first, second = record_lines(P="one"), record_lines(P="two")
        block = "\n".join(first) + "\n\n" + "\n".join(second)
        for name, text in {
            "no final newline": block,
            "one final newline": block + "\n",
            "empty lines at the end": block + "\n\n\n\n",
            "empty lines at the start": "\n\n" + block + "\n",
            "several empty lines between": "\n".join(first) + "\n\n\n\n" + "\n".join(second) + "\n",
        }.items():
            with self.subTest(name):
                records = alpine.parse_index_text(text)
                self.assertEqual([record.P for record in records], ["one", "two"])

    def test_parse_index_text_of_nothing_returns_no_records(self):
        for text in ("", "\n", "\n\n\n", b"", b"\n"):
            with self.subTest(text=text):
                self.assertEqual(alpine.parse_index_text(text), [])

    def test_parse_index_text_keeps_only_the_fields_the_pipeline_uses(self):
        record = self.parse_one(
            T="a description", U="https://example.invalid", L="MIT", o="origin", m="someone",
            t="1700000000", c="abcdef", I="123", i="x", r="y", z="anything",
        )
        self.assertEqual(
            record,
            alpine.IndexRecord(P="pkg", V="1.2.3-r0", A="aarch64", C=fake_checksum("record")),
        )
        self.assertEqual((record.D, record.p, record.k, record.S), ((), (), 0, None))

    def test_parse_index_text_splits_lines_on_newline_only(self):
        # str.splitlines() would split T's value at U+2028 and see a second P.
        record = self.parse_one(T="a\u2028P:evil\x0b\x0c\x85b")
        self.assertEqual(record.P, "pkg")
        # A carriage return is part of the value, so a CRLF file is refused.
        crlf = text_of(record_lines()).replace("\n", "\r\n")
        self.assert_parse_refused(crlf, "index record 1")

    def test_parse_index_text_accepts_a_repeated_letter_in_different_records(self):
        records = alpine.parse_index_text(text_of(record_lines(), record_lines(P="other")))
        self.assertEqual([record.P for record in records], ["pkg", "other"])

    # -- criterion 2 --------------------------------------------------------

    def test_parse_index_text_line_without_a_field_letter_is_refused(self):
        bad_lines = [
            "garbage", "P", "PV:x", "1:x", ":x", " P:x", "\tP:x", "\u00e9:x", "::", "-:x",
            "P x", "\ufeffT:x", "   ",
        ]
        for line in bad_lines:
            with self.subTest(line=ascii(line)):
                text = text_of(record_lines() + [line])
                self.assert_parse_refused(text, "index record 1", "line 5", "X:value")
        text = text_of(record_lines(), record_lines(P="second") + ["garbage"])
        self.assert_parse_refused(text, "index record 2")

    def test_parse_index_text_repeated_field_letter_is_refused(self):
        for line in ("P:other", "T:first", "k:1"):
            with self.subTest(line=line):
                lines = record_lines(T="first", k="1") + [line]
                self.assert_parse_refused(text_of(lines), "index record 1", "appears twice")
        text = text_of(record_lines(), record_lines() + ["V:2"])
        self.assert_parse_refused(text, "index record 2", "field V appears twice")

    def test_parse_index_text_invalid_utf8_is_refused(self):
        good = text_of(record_lines(T="caf\u00e9")).encode("utf-8")
        self.assertEqual(alpine.parse_index_text(good)[0].P, "pkg")  # control: valid UTF-8
        bad = {
            "lone continuation byte": good.replace(b"caf\xc3\xa9", b"caf\xa9"),
            "truncated sequence": good.replace(b"caf\xc3\xa9", b"caf\xc3"),
            "latin-1 text": good.replace(b"caf\xc3\xa9", b"caf\xe9"),
            "encoded surrogate": good.replace(b"caf\xc3\xa9", b"\xed\xa0\x80"),
            "overlong slash": good.replace(b"caf\xc3\xa9", b"\xc0\xaf"),
            "UTF-16": text_of(record_lines()).encode("utf-16"),
        }
        for name, data in bad.items():
            with self.subTest(name):
                self.assert_parse_refused(data, "not valid UTF-8")
        bom = b"\xef\xbb\xbf" + good  # a decoded BOM stays in the text and breaks line 1
        self.assert_parse_refused(bom, "index record 1")

    # -- criterion 3 --------------------------------------------------------

    def test_parse_index_text_missing_required_field_names_the_record_number(self):
        for letter in "CPVA":
            with self.subTest(letter=letter):
                self.assert_parse_refused(
                    text_of(record_lines(**{letter: None})), "index record 1", f"field {letter} is missing"
                )
                text = text_of(record_lines(), record_lines(**{letter: None}))
                self.assert_parse_refused(text, "index record 2", f"field {letter} is missing")
        text = text_of(record_lines(), record_lines(), ["T:only an ignored field"])
        self.assert_parse_refused(text, "index record 3", "is missing")

    # -- criterion 4 --------------------------------------------------------

    def test_parse_index_text_architecture_values(self):
        for value in ("aarch64", "noarch"):
            self.assertEqual(self.parse_one(A=value).A, value)
        for value in ("", "x86_64", "armv7", "arm64", "all", "AARCH64", "aarch64 ", " aarch64",
                      "aarch64\r", "aarch64x", "noarch,aarch64"):
            with self.subTest(value=ascii(value)):
                self.assert_parse_refused(text_of(record_lines(A=value)), "index record 1", "field A")

    def test_parse_index_text_checksum_values(self):
        digits = "A" * 27
        for value in (fake_checksum("a"), f"Q1{digits}=", "Q1" + "+/" * 13 + "A=", "Q1" + "09" * 13 + "z="):
            with self.subTest(accepted=value):
                self.assertEqual(self.parse_one(C=value).C, value)
        bad = [
            "", "Q1", f"Q2{digits}=", f"q1{digits}=", f"Q1{'A' * 26}=", f"Q1{'A' * 28}=",
            f"Q1{digits}", f"Q1{digits}==", f"Q1{'A' * 26}-=", f"Q1{'A' * 26}_=",
            f"Q1{'A' * 26}\u00e9=", f"Q1{digits}=\r", f" Q1{digits}=", f"Q1{digits}= ",
            "Q2" + "A" * 43 + "=",  # the shape of a SHA-256 checksum
        ]
        for value in bad:
            with self.subTest(value=ascii(value)):
                self.assert_parse_refused(text_of(record_lines(C=value)), "index record 1", "field C")

    # -- criterion 5 --------------------------------------------------------

    def test_parse_index_text_priority_values(self):
        for value, expected in {"0": 0, "1": 1, "65535": 65535, "007": 7, "00000": 0}.items():
            with self.subTest(value=value):
                self.assertEqual(self.parse_one(k=value).k, expected)
        for value in ("65536", "70000", "-1", "+1", "1.5", "", " 1", "1 ", "a", "0x10",
                      "\uff11", "\u0663", "1e3", "99999999999999999999"):
            with self.subTest(value=ascii(value)):
                self.assert_parse_refused(text_of(record_lines(k=value)), "index record 1", "field k")

    def test_parse_index_text_size_values(self):
        accepted = {"0": 0, "123456": 123456, "999999999999999999": 999999999999999999,
                    "0000000000000000000000012": 12}
        for value, expected in accepted.items():
            with self.subTest(value=value):
                self.assertEqual(self.parse_one(S=value).S, expected)
        for value in ("1000000000000000000", "-5", "1.0", "", "12a", "1_000", " 5", "5\r", "\uff11"):
            with self.subTest(value=ascii(value)):
                self.assert_parse_refused(text_of(record_lines(S=value)), "index record 1", "field S")

    def test_parse_index_text_dependency_and_provides_tokens_are_lists_of_the_words(self):
        record = self.parse_one(D="a  b>=1.2 so:libx.so.1 !c ", p="cmd:sh so:x=1.2 cmd:sh")
        self.assertEqual(record.D, ("a", "b>=1.2", "so:libx.so.1", "!c"))
        self.assertEqual(record.p, ("cmd:sh", "so:x=1.2", "cmd:sh"))
        empty = self.parse_one(D="", p="")
        self.assertEqual((empty.D, empty.p), ((), ()))

    def test_parse_index_text_package_name_and_version_follow_the_name_rule(self):
        self.assertEqual(self.parse_one(P="x" * 255).P, "x" * 255)
        for field in "PV":
            for value in ("", ".a", "-a", "a b", "a/b", "a\u00e9", "x" * 256, "a\x1b[31m"):
                with self.subTest(field=field, value=ascii(value)):
                    self.assert_parse_refused(
                        text_of(record_lines(**{field: value})), "index record 1", f"field {field}"
                    )


class LoadIndexTests(IndexArchiveTestCase):
    """load_index: the URL, the download cache and the key directory (requirement 8.6)."""

    def setUp(self):
        super().setUp()
        self.cache = self.path("cache")
        self.curl_calls = []
        self.served = []  # bytes that the next curl runs write, in order
        real_run = subprocess.run

        def run(argv, **kwargs):
            if argv and argv[0] == alpine.CURL:
                output = argv[argv.index("--output") + 1]
                self.curl_calls.append(list(argv))
                if not self.served:
                    raise AssertionError("curl was run more often than the test scripted")
                write_file(output, self.served.pop(0))
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            return real_run(argv, **kwargs)  # openssl, for the signature check

        self.patch_object(
            alpine,
            "subprocess",
            types.SimpleNamespace(
                run=run, DEVNULL=subprocess.DEVNULL, CompletedProcess=subprocess.CompletedProcess
            ),
        )
        self.patch_object(alpine, "download", self._real_download)
        self.addCleanup(lambda: self.assertEqual(self.served, [], "scripted bytes were not used"))

    def dl_listing(self):
        try:
            return sorted(os.listdir(os.path.join(self.cache, "dl")))
        except FileNotFoundError:
            return []

    def test_load_index_downloads_the_repository_index_verifies_it_and_keeps_it_by_name(self):
        archives = {"main": self.archive(), "community": self.archive(
            index_text_from_records(SAMPLE_RECORDS[:2]))}
        for repository, archive in archives.items():
            with self.subTest(repository):
                self.served.append(archive.data)
                records = alpine.load_index(self.cache, BRANCH, repository, key_dir=self.key_dir)
                expected = list(SAMPLE_RECORDS) if repository == "main" else list(SAMPLE_RECORDS[:2])
                self.assertEqual(records, expected)
                call = self.curl_calls[-1]
                self.assertEqual(
                    call[-1], f"{MIRROR}/{BRANCH}/{repository}/aarch64/APKINDEX.tar.gz"
                )
                part = os.path.join(self.cache, "dl", f"APKINDEX-{BRANCH}-{repository}.tar.gz.part")
                self.assertEqual(call[call.index("--output") + 1], part)
        self.assertEqual(
            self.dl_listing(),
            [f"APKINDEX-{BRANCH}-community.tar.gz", f"APKINDEX-{BRANCH}-main.tar.gz"],
        )
        self.assertEqual(
            read_file(os.path.join(self.cache, "dl", f"APKINDEX-{BRANCH}-main.tar.gz")),
            archives["main"].data,
        )

    def test_load_index_verifies_a_cached_index_again_and_does_not_download_it(self):
        self.served.append(self.archive().data)
        first = alpine.load_index(self.cache, BRANCH, "main", key_dir=self.key_dir)
        again = alpine.load_index(self.cache, BRANCH, "main", key_dir=self.key_dir)
        self.assertEqual(again, first)
        self.assertEqual(len(self.curl_calls), 1)
        cached = os.path.join(self.cache, "dl", f"APKINDEX-{BRANCH}-main.tar.gz")
        write_file(cached, complement_byte(read_file(cached), len(read_file(cached)) - 1))
        with self.assertRaises(alpine.VerificationError) as caught:
            alpine.load_index(self.cache, BRANCH, "main", key_dir=self.key_dir)
        self.assertTrue(str(caught.exception).startswith(f"APKINDEX-{BRANCH}-main.tar.gz: "))
        self.assertEqual(len(self.curl_calls), 1)  # no second download attempt
        self.assertEqual(self.dl_listing(), [])  # the file that failed is gone

    def test_load_index_that_fails_verification_names_the_file_and_repository_and_keeps_nothing(self):
        good = self.archive()
        bad = self.archive(signature=complement_byte(good.signature, 0))
        self.served.append(bad.data)
        with self.assertRaises(alpine.VerificationError) as caught:
            alpine.load_index(self.cache, BRANCH, "community", key_dir=self.key_dir)
        message = str(caught.exception)
        self.assertTrue(message.isascii() and message.isprintable(), ascii(message))
        self.assertTrue(message.startswith(f"APKINDEX-{BRANCH}-community.tar.gz: index of repository"))
        self.assertIn("repository community", message)
        self.assertIn("signature check failed", message)
        self.assertNotIn(MARKER, message)
        self.assertEqual(self.dl_listing(), [])
        self.assertEqual(len(self.curl_calls), 1)

    def test_load_index_refuses_a_repository_or_branch_the_url_builder_refuses(self):
        for repository in ("testing", "releases", "Main", "", None, "main/", "../main"):
            with self.subTest(repository=repository):
                with self.assertRaises(alpine.VerificationError):
                    alpine.load_index(self.cache, BRANCH, repository, key_dir=self.key_dir)
        for branch in ("3.99", "v3", "edge", "v3.99/", "", None):
            with self.subTest(branch=branch):
                with self.assertRaises(alpine.VerificationError):
                    alpine.load_index(self.cache, branch, "main", key_dir=self.key_dir)
        self.assertEqual(self.curl_calls, [])
        self.assertFalse(os.path.exists(self.cache))

    def test_load_index_uses_the_checked_in_key_directory_by_default(self):
        key_dir = alpine.default_key_dir()
        self.assertEqual(key_dir, os.path.join(os.path.realpath(_HERE), "pins", "alpine-keys"))
        names = sorted(os.listdir(key_dir))
        self.assertTrue(names and all(alpine.is_valid_key_name(name) for name in names), names)
        # An archive that names a real Alpine key but is signed by the test key: the
        # checked-in key is found (so the failure is a bad signature, not an unknown key).
        self.served.append(self.archive(key_name=names[0]).data)
        with self.assertRaises(alpine.VerificationError) as caught:
            alpine.load_index(self.cache, BRANCH, "main")
        self.assertIn("signature check failed", str(caught.exception))
        self.assertNotIn("unknown signing key", str(caught.exception))
        # The key of the test is not in the checked-in directory.
        self.served.append(self.archive().data)
        with self.assertRaises(alpine.VerificationError) as caught:
            alpine.load_index(self.cache, BRANCH, "main")
        self.assertIn("unknown signing key", str(caught.exception))


# ---------------------------------------------------------------------------
# Apk verification tests (requirement 9)
# ---------------------------------------------------------------------------
#
# An Apk_File is built from three gzip streams: a signature stream, a control
# stream (a tar with `.PKGINFO`, which holds the datahash) and a data stream. The
# builder computes the control checksum and the datahash from the bytes it
# actually puts in the file, so every refusal below is caused by the one thing
# the test breaks and by no other check. verify_apk() is pure Python: these tests
# start no process.

APK_PACKAGE = "pkg"
APK_VERSION = "1.0-r0"
APK_LABEL = f"apk '{APK_PACKAGE}-{APK_VERSION}': "  # the start of every refusal message

DATA_MEMBERS = (
    ("usr/", b"", tarfile.DIRTYPE),
    ("usr/bin/", b"", tarfile.DIRTYPE),
    ("usr/bin/hello", b"#!/bin/sh\necho hello " + MARKER.encode("ascii") + b"\n"),
    ("etc/hello.conf", b"greeting = " + MARKER.encode("ascii") + b"\n"),
)


def control_checksum(control_stream):
    """The `C:` value of a control stream: `Q1` plus the base64 of its SHA-1."""
    return "Q1" + base64.b64encode(hashlib.sha1(control_stream).digest()).decode("ascii")


def standard_control_members(datahash):
    """The members of a normal control tar: `.PKGINFO` with one datahash line, and a script."""
    pkginfo = (
        f"# Generated by abuild\npkgname = {APK_PACKAGE}\npkgver = {APK_VERSION}\n"
        f"pkgdesc = synthetic package {MARKER}\ndatahash = {datahash}\n"
    ).encode("ascii")
    return [(".PKGINFO", pkginfo), (".post-install", b"#!/bin/sh\necho " + MARKER.encode() + b"\n")]


def make_apk(
    *,
    data_members=DATA_MEMBERS,
    control_members=standard_control_members,
    data_stream=None,
    data_extra=b"",
    signature_stream=None,
    control_stream=None,
    datahash=None,
    record_checksum=None,
    order=("signature", "control", "data"),
):
    """Build a synthetic Apk_File and the Index_Record that names it.

    `control_members(datahash)` returns the control tar members. `data_stream`
    replaces the compressed data stream and `data_extra` is appended to it (a
    fourth stream, or trailing bytes); the datahash covers both, as the real one
    covers everything after the control stream. `datahash` and `record_checksum`
    override the computed values, and `order` permutes the three streams.
    Returns a namespace with `data` (the file), the three streams, `data_part`
    (what the datahash covers), `data_plain` (the data tar), `record` and `parts`.
    """
    data_plain = make_tar(list(data_members), end_blocks=False)
    if data_stream is None:
        data_stream = gz(data_plain)
    data_part = data_stream + data_extra
    computed_hash = hashlib.sha256(data_part).hexdigest()
    if control_stream is None:
        control_stream = gz(
            make_tar(control_members(computed_hash if datahash is None else datahash), end_blocks=False)
        )
    if signature_stream is None:
        signature_stream = gz(
            make_tar([(".SIGN.RSA.airlock-test@example.invalid-0001.rsa.pub", b"\x01" * 256)],
                     end_blocks=False)
        )
    parts = {"signature": signature_stream, "control": control_stream, "data": data_part}
    record = alpine.IndexRecord(
        P=APK_PACKAGE,
        V=APK_VERSION,
        A="aarch64",
        C=control_checksum(control_stream) if record_checksum is None else record_checksum,
    )
    return types.SimpleNamespace(
        data=b"".join(parts[name] for name in order),
        signature_stream=signature_stream,
        control_stream=control_stream,
        data_stream=data_stream,
        data_part=data_part,
        data_plain=data_plain,
        record=record,
        parts=parts,
    )


def an_other_data_stream():
    """A valid gzip stream of a tar that differs from the default data tar."""
    return gz(make_tar([("usr/bin/other", b"other bytes\n")], end_blocks=False))


class ApkTestCase(HermeticTestCase):
    """Base class: apk verification starts no process and holds no network."""

    def setUp(self):
        super().setUp()
        self.forbid_processes()

    def assert_apk_refused(self, apk, expect=None, record=None):
        """verify_apk raises VerificationError that names the package; return its text."""
        data = getattr(apk, "data", apk)
        record = getattr(apk, "record", None) if record is None else record
        with self.assertRaises(alpine.VerificationError) as caught:
            alpine.verify_apk(data, record)
        text = str(caught.exception)
        self.assertTrue(text.isascii() and text.isprintable(), ascii(text))
        self.assertTrue(text.startswith(APK_LABEL), text)
        self.assertNotIn(MARKER, text)
        if expect is not None:
            self.assertIn(expect, text)
        return text


class ApkAcceptTests(ApkTestCase):
    """Positive controls: files that must verify (requirement 9 criteria 1, 7 and 9)."""

    def test_apk_valid_file_is_verified_and_returns_the_data_stream_tar(self):
        apk = make_apk()
        verified = alpine.verify_apk(apk.data, apk.record)
        self.assertIsInstance(verified, alpine.VerifiedApk)
        self.assertEqual(verified.data_stream_tar, apk.data_plain)
        self.assertIs(type(verified.data_stream_tar), bytes)
        # The tar that comes back is the one the members converter reads.
        names = [member.name for member in alpine.members_from_tar(verified.data_stream_tar)]
        self.assertEqual(names, ["usr", "usr/bin", "usr/bin/hello", "etc/hello.conf"])

    def test_apk_bytes_like_input_is_accepted_and_other_input_is_a_type_error(self):
        apk = make_apk()
        for wrapper in (bytes, bytearray, memoryview):
            with self.subTest(wrapper.__name__):
                verified = alpine.verify_apk(wrapper(apk.data), apk.record)
                self.assertEqual(verified.data_stream_tar, apk.data_plain)
        for bad in ("text", None, 5, [1, 2]):
            with self.subTest(bad=repr(bad)), self.assertRaises(TypeError):
                alpine.verify_apk(bad, apk.record)

    def test_apk_garbage_signature_stream_does_not_change_the_result(self):
        reference = alpine.verify_apk(make_apk().data, make_apk().record)
        garbage = {
            "not a tar": gz(b"garbage " * 50),
            "empty": gz(b""),
            "random tar": gz(make_tar([("x", bytes(range(256)))])),
            "another signature": gz(make_tar([(".SIGN.RSA256.nobody.rsa.pub", b"\xff" * 64)])),
        }
        for label, stream in garbage.items():
            with self.subTest(label):
                apk = make_apk(signature_stream=stream)
                self.assertEqual(alpine.verify_apk(apk.data, apk.record), reference)

    def test_apk_data_stream_of_zero_bytes_is_accepted(self):
        apk = make_apk(data_members=[])
        self.assertEqual(alpine.verify_apk(apk.data, apk.record).data_stream_tar, b"")

    def test_apk_editing_the_file_after_the_call_does_not_change_the_returned_tar(self):
        apk = make_apk()
        path = write_file(self.path("pkg.apk"), apk.data)
        verified = alpine.verify_apk(read_file(path), apk.record)
        before = verified.data_stream_tar
        write_file(path, apk.data[:-1] + b"X")
        self.assertEqual(verified.data_stream_tar, before)
        self.assertEqual(before, apk.data_plain)
        # A mutable buffer is copied at the start of the call.
        buffer = bytearray(apk.data)
        verified = alpine.verify_apk(buffer, apk.record)
        for index in range(len(buffer)):
            buffer[index] ^= 0xFF
        self.assertEqual(verified.data_stream_tar, apk.data_plain)

    def test_apk_verified_result_is_a_frozen_value(self):
        apk = make_apk()
        verified = alpine.verify_apk(apk.data, apk.record)
        with self.assertRaises(Exception):
            verified.data_stream_tar = b"x"


class ApkStreamStructureTests(ApkTestCase):
    """Exactly three complete gzip streams and nothing after them (requirement 9 criteria 1, 2)."""

    def test_apk_with_zero_one_or_two_streams_is_refused(self):
        apk = make_apk()
        cases = {
            "no bytes": (b"", "holds 0 gzip stream(s)"),
            "one stream": (apk.signature_stream, "holds 1 gzip stream(s)"),
            "two streams": (apk.signature_stream + apk.control_stream, "holds 2 gzip stream(s)"),
        }
        for label, (data, expect) in cases.items():
            with self.subTest(label):
                self.assert_apk_refused(data, expect=expect, record=apk.record)

    def test_apk_with_four_streams_is_refused_even_when_the_datahash_covers_them(self):
        apk = make_apk(data_extra=gz(make_tar([("x", b"x")], end_blocks=False)))
        self.assertEqual(
            hashlib.sha256(apk.data_part).hexdigest(),
            hashlib.sha256(apk.data[len(apk.signature_stream) + len(apk.control_stream):]).hexdigest(),
        )
        self.assert_apk_refused(apk, expect="has bytes after gzip stream 3")

    def test_apk_with_bytes_after_the_last_stream_is_refused_even_when_the_datahash_covers_them(
        self,
    ):
        for extra in (b"\0", b"x", b"\0" * 512, b"\x1f\x8b"):
            with self.subTest(extra=extra[:4]):
                apk = make_apk(data_extra=extra)
                self.assert_apk_refused(apk, expect="has bytes after gzip stream 3")

    def test_apk_with_bytes_after_the_last_stream_that_the_datahash_does_not_cover_is_refused(self):
        apk = make_apk()
        self.assert_apk_refused(apk.data + b"\0", expect="datahash mismatch", record=apk.record)
        self.assert_apk_refused(apk.data + apk.data_stream, expect="datahash mismatch", record=apk.record)

    def test_apk_with_a_truncated_stream_is_refused(self):
        for label in ("signature", "control", "data"):
            apk = make_apk()
            stream = apk.parts[label]
            for cut in (1, 8, len(stream) // 2):
                with self.subTest(label, cut=cut):
                    parts = dict(apk.parts)
                    parts[label] = stream[:-cut]
                    rebuilt = make_apk(
                        signature_stream=parts["signature"],
                        control_stream=parts["control"] if label == "control" else None,
                        data_stream=parts["data"] if label == "data" else None,
                    )
                    self.assert_apk_refused(rebuilt)

    def test_apk_with_a_stream_that_does_not_decompress_is_refused(self):
        junk = b"this is not a gzip stream " * 4
        for label, number in (("signature", 1), ("control", 2), ("data", 3)):
            with self.subTest(label):
                rebuilt = make_apk(
                    signature_stream=junk if label == "signature" else None,
                    control_stream=junk if label == "control" else None,
                    data_stream=junk if label == "data" else None,
                )
                text = self.assert_apk_refused(rebuilt, expect=f"gzip stream {number} ({label})")
                self.assertIn("not a valid gzip stream", text)

    def test_apk_with_a_stream_over_the_decompress_cap_is_refused(self):
        self.patch_object(alpine, "DECOMPRESS_CAP", 4096)
        big = make_tar([("big", b"\0" * 8192)], end_blocks=False)
        self.assertGreater(len(big), 4096)
        self.assertLess(len(gz(big)), 4096)  # tiny compressed: the cap is the only barrier
        for label, number in (("signature", 1), ("control", 2), ("data", 3)):
            with self.subTest(label):
                rebuilt = make_apk(
                    signature_stream=gz(big) if label == "signature" else None,
                    control_stream=gz(big) if label == "control" else None,
                    data_stream=gz(big) if label == "data" else None,
                )
                self.assert_apk_refused(
                    rebuilt, expect=f"gzip stream {number} ({label}): gzip stream inflates to more than 4096"
                )

    def test_apk_with_the_control_and_data_streams_exchanged_is_refused(self):
        apk = make_apk()
        exchanged = make_apk(order=("signature", "data", "control"))
        self.assertEqual(
            exchanged.data,
            apk.signature_stream + apk.data_stream + apk.control_stream,
        )
        text = self.assert_apk_refused(exchanged, expect="control checksum mismatch")
        self.assertNotIn("datahash", text)


class ApkChecksumTests(ApkTestCase):
    """The control checksum, the Pkginfo and the datahash (requirement 9 criteria 3 to 6, 10)."""

    def test_apk_with_a_wrong_control_checksum_is_refused(self):
        other_checksum = control_checksum(b"another control stream")
        wrong = {
            "other digest": other_checksum,
            "checksum of the data stream": control_checksum(make_apk().data_stream),
            "empty": "",
            "no prefix": other_checksum[2:],
            "last character": make_apk().record.C[:-2] + ("A=" if make_apk().record.C[-2] != "A" else "B="),
        }
        for label, value in wrong.items():
            with self.subTest(label):
                apk = make_apk(record_checksum=value)
                self.assert_apk_refused(apk, expect="control checksum mismatch")

    def test_apk_checksum_belongs_to_the_control_stream_not_to_the_whole_file(self):
        apk = make_apk()
        for label, value in {
            "sha-1 of the file": control_checksum(apk.data),
            "sha-1 of the inflated control tar": control_checksum(
                gzip.decompress(apk.control_stream)
            ),
        }.items():
            with self.subTest(label):
                self.assert_apk_refused(
                    apk.data, expect="control checksum mismatch",
                    record=apk.record.__class__(**{**apk.record.__dict__, "C": value}),
                )

    def test_apk_without_a_usable_pkginfo_is_refused(self):
        def lines(*text_lines):
            return lambda datahash: [(".PKGINFO", ("\n".join(text_lines) + "\n").encode("ascii"))]

        cases = {
            "no Pkginfo member": (
                lambda datahash: [("other", b"x")], "holds no .PKGINFO member"),
            "Pkginfo as a directory": (
                lambda datahash: [(".PKGINFO/", b"", tarfile.DIRTYPE)], "is not a regular file"),
            "Pkginfo as a symlink": (
                lambda datahash: [(".PKGINFO", b"", tarfile.SYMTYPE, "elsewhere")],
                "is not a regular file"),
            "two Pkginfo members": (
                lambda datahash: standard_control_members(datahash)[:1]
                + standard_control_members(datahash)[:1],
                "2 .PKGINFO members",
            ),
            "Pkginfo without a datahash line": (
                lines("pkgname = pkg", "pkgver = 1"), "has no datahash line"),
            "datahash only in a comment": (
                lambda datahash: [(".PKGINFO", f"# datahash = {datahash}\n".encode())],
                "has no datahash line"),
            "datahash of another key": (
                lambda datahash: [(".PKGINFO", f"xdatahash = {datahash}\n".encode())],
                "has no datahash line"),
            "datahash of 63 digits": (
                lambda datahash: [(".PKGINFO", f"datahash = {datahash[:-1]}\n".encode())],
                "is not `datahash = <64 lowercase"),
            "datahash of 65 digits": (
                lambda datahash: [(".PKGINFO", f"datahash = {datahash}0\n".encode())],
                "is not `datahash = <64 lowercase"),
            "datahash in uppercase hex": (
                lambda datahash: [(".PKGINFO", f"datahash = {datahash.upper()}\n".encode())],
                "is not `datahash = <64 lowercase"),
            "empty datahash value": (
                lambda datahash: [(".PKGINFO", b"datahash = \n")], "is not `datahash = <64 lowercase"),
            "datahash without a value": (
                lambda datahash: [(".PKGINFO", b"datahash =\n")], "is not `datahash = <64 lowercase"),
            "datahash without spaces": (
                lambda datahash: [(".PKGINFO", f"datahash={datahash}\n".encode())],
                "is not `datahash = <64 lowercase"),
            "datahash with trailing text": (
                lambda datahash: [(".PKGINFO", f"datahash = {datahash} x\n".encode())],
                "is not `datahash = <64 lowercase"),
            "datahash that is not hex": (
                lambda datahash: [(".PKGINFO", ("datahash = " + "g" * 64 + "\n").encode())],
                "is not `datahash = <64 lowercase"),
            "two datahash lines, equal": (
                lambda datahash: [(".PKGINFO", f"datahash = {datahash}\ndatahash = {datahash}\n".encode())],
                "2 datahash lines"),
            "two datahash lines, one wrong": (
                lambda datahash: [(".PKGINFO", f"datahash = {'0' * 64}\ndatahash = {datahash}\n".encode())],
                "2 datahash lines"),
        }
        for label, (members, expect) in cases.items():
            with self.subTest(label):
                apk = make_apk(control_members=members)
                self.assert_apk_refused(apk, expect=expect)

    def test_apk_with_an_empty_control_tar_is_refused(self):
        cases = {
            "an empty tar with its end blocks": (gz(b"\0" * 1024), "holds no .PKGINFO member"),
            "a control stream of zero bytes": (gz(b""), "control stream: not a readable tar archive"),
        }
        for label, (stream, expect) in cases.items():
            with self.subTest(label):
                self.assert_apk_refused(make_apk(control_stream=stream), expect=expect)

    def test_apk_with_a_datahash_that_does_not_match_the_data_stream_is_refused(self):
        wrong_hashes = {
            "all zero": "0" * 64,
            "hash of the control stream": hashlib.sha256(make_apk().control_stream).hexdigest(),
            "hash of the inflated data tar": hashlib.sha256(make_apk().data_plain).hexdigest(),
            "sha-1 digits padded": hashlib.sha1(make_apk().data_stream).hexdigest() + "0" * 24,
        }
        for label, value in wrong_hashes.items():
            with self.subTest(label):
                apk = make_apk(datahash=value)
                self.assert_apk_refused(apk, expect="datahash mismatch")

    def test_apk_with_a_swapped_data_stream_is_refused(self):
        apk = make_apk()
        other = an_other_data_stream()
        self.assertNotEqual(other, apk.data_stream)
        self.assertEqual(gzip.decompress(other)[:13], b"usr/bin/other"[:13])
        swapped = apk.signature_stream + apk.control_stream + other  # the control still names the old hash
        text = self.assert_apk_refused(swapped, expect="datahash mismatch", record=apk.record)
        self.assertNotIn("control checksum", text)
        # The vacuity check: the same other stream verifies when the control names its hash.
        consistent = make_apk(data_stream=other)
        self.assertEqual(
            alpine.verify_apk(consistent.data, consistent.record).data_stream_tar,
            gzip.decompress(other),
        )

    def test_apk_with_a_data_stream_of_another_package_is_refused(self):
        first = make_apk()
        second = make_apk(data_members=[("usr/bin/second", b"second\n")])
        self.assertNotEqual(first.data_stream, second.data_stream)
        for label, data in {
            "second data under the first control": first.signature_stream + first.control_stream + second.data_stream,
            "first data under the second control": second.signature_stream + second.control_stream + first.data_stream,
        }.items():
            with self.subTest(label):
                record = first.record if label.startswith("second data") else second.record
                self.assert_apk_refused(data, expect="datahash mismatch", record=record)

    def test_apk_control_checksum_is_checked_before_the_datahash(self):
        apk = make_apk(datahash="0" * 64, record_checksum=control_checksum(b"nothing"))
        text = self.assert_apk_refused(apk)
        self.assertIn("control checksum mismatch", text)

    def test_apk_data_stream_bomb_with_a_wrong_hash_fails_on_the_hash_not_on_inflation(self):
        self.patch_object(alpine, "DECOMPRESS_CAP", 1 << 20)
        bomb = gz(make_tar([("bomb", b"\0" * (8 << 20))], end_blocks=False))
        self.assertLess(len(bomb), 1 << 16)
        apk = make_apk(data_stream=bomb, datahash="1" * 64)
        started = []
        real_inflate = alpine._inflate_gzip_stream

        def counting_inflate(data, start=0):
            started.append(start)
            return real_inflate(data, start)

        self.patch_object(alpine, "_inflate_gzip_stream", counting_inflate)
        text = self.assert_apk_refused(apk, expect="datahash mismatch")
        self.assertNotIn("inflates", text)
        self.assertEqual(
            started, [0, len(apk.signature_stream)], "only the signature and control streams were inflated"
        )
        # The vacuity check: with the right hash the same bomb fails on inflation.
        honest = make_apk(data_stream=bomb)
        self.assert_apk_refused(honest, expect="inflates to more than")

    def test_apk_data_tar_is_not_parsed_before_both_checks_passed(self):
        apk = make_apk(data_stream=gz(b"this is not a tar archive " * 30), record_checksum=control_checksum(b"x"))
        calls = []
        real_read = alpine._read_tar_entries

        def watching(tar_bytes, *args, **kwargs):
            calls.append(len(tar_bytes))
            return real_read(tar_bytes, *args, **kwargs)

        self.patch_object(alpine, "_read_tar_entries", watching)
        self.assert_apk_refused(apk, expect="control checksum mismatch")
        self.assertEqual(calls, [], "no tar was read after a failed control checksum")

    def test_apk_errors_name_the_package_with_ascii_escapes_and_hold_no_file_bytes(self):
        apk = make_apk(datahash="0" * 64)
        record = alpine.IndexRecord(
            P="we\nird\x1b[31m", V="1é", A="aarch64", C=apk.record.C
        )
        with self.assertRaises(alpine.VerificationError) as caught:
            alpine.verify_apk(apk.data, record)
        text = str(caught.exception)
        self.assertTrue(text.startswith(f"apk {ascii('we' + chr(10) + 'ird' + chr(27) + '[31m-1' + chr(233))}: "), text)
        self.assertTrue(text.isascii() and text.isprintable(), ascii(text))
        self.assertNotIn(MARKER, text)
        self.assertNotIn(hashlib.sha256(apk.data_part).hexdigest(), text)
        self.assertNotIn("0" * 64, text)


class ApkPropertyTests(ApkTestCase):
    """Properties 7 and 8: tamper and truncation of an Apk_File (requirement 9).

    **Validates: Requirements 9.11, 9.12**

    The file is small on purpose, so every byte position and every prefix length
    can be tried. Each case is one position, so no random draw is needed.
    """

    def setUp(self):
        super().setUp()
        self.apk = make_apk(data_members=[("usr/bin/x", b"x\n")])
        self.assertEqual(
            self.apk.data,
            self.apk.signature_stream + self.apk.control_stream + self.apk.data_stream,
        )
        verified = alpine.verify_apk(self.apk.data, self.apk.record)  # the positive control
        self.assertEqual(verified.data_stream_tar, self.apk.data_plain)

    # Feature: guest-image, Property 7: Apk tamper
    def test_apk_tamper_property(self):
        start = len(self.apk.signature_stream)
        positions = range(start, len(self.apk.data))  # the control and the data stream
        self.assertGreater(len(positions), 100)
        for position in positions:
            changed = complement_byte(self.apk.data, position)
            self.assertNotEqual(changed, self.apk.data)
            try:
                result = alpine.verify_apk(changed, self.apk.record)
            except alpine.VerificationError as exc:
                self.assertTrue(str(exc).startswith(APK_LABEL), str(exc))
                continue
            self.fail(f"byte {position} was complemented and the apk verified: {result!r}")

    # Feature: guest-image, Property 8: Apk truncation
    def test_apk_truncation_property(self):
        for length in range(len(self.apk.data)):
            with self.assertRaises(alpine.VerificationError, msg=f"prefix of {length} bytes"):
                alpine.verify_apk(self.apk.data[:length], self.apk.record)
        alpine.verify_apk(self.apk.data, self.apk.record)  # the whole file is the control

    def test_apk_signature_stream_bytes_are_not_part_of_the_trust(self):
        """The signature stream is excluded from property 7 because it carries no trust."""
        accepted = 0
        for position in range(len(self.apk.signature_stream)):
            try:
                alpine.verify_apk(complement_byte(self.apk.data, position), self.apk.record)
            except alpine.VerificationError:
                continue
            accepted += 1
        self.assertGreater(accepted, 0)


class SecurityRulesRegisterTests(HermeticTestCase):
    """The register at the bottom of this file must be usable by the Mutation_Run."""

    @staticmethod
    def all_test_names():
        names = []
        for value in globals().values():
            if (
                isinstance(value, type)
                and issubclass(value, unittest.TestCase)
                and value.__module__ == __name__
            ):
                names.extend(name for name in dir(value) if name.startswith("test_"))
        return names

    def test_security_rules_register_entries_are_well_formed(self):
        source = read_file(os.path.join(_HERE, "alpine.py")).decode("utf-8")
        names = self.all_test_names()
        self.assertEqual(len(names), len(set(names)), "test names must be unique in the module")
        self.assertTrue(SECURITY_RULES)
        for entry in SECURITY_RULES:
            with self.subTest(old=entry["old"][:50]):
                self.assertEqual(
                    set(entry), {"criteria", "rule", "tests", "file", "old", "new"}
                )
                self.assertEqual(entry["file"], "image/alpine.py")
                self.assertEqual(source.count(entry["old"]), 1, "old text must occur once")
                self.assertNotEqual(entry["old"], entry["new"])
                compile(source.replace(entry["old"], entry["new"]), "alpine.py", "exec")
                self.assertTrue(entry["tests"])
                for test_name in entry["tests"]:
                    holders = [name for name in names if test_name in name]
                    self.assertEqual(holders, [test_name], test_name)


# ===========================================================================
# 4. SECURITY_RULES (the Security_Rule_Register of this module)
# ===========================================================================
#
# One entry per mutation. "file" is relative to the repository root; "old" occurs
# exactly once in that file; "tests" are bare test-method names, each unique in
# this module and not contained in another method name; at least one must fail
# on the mutated copy. Append the entries of later tasks to the end of the list.
#
# Requirement 3 criterion 8: a PINS file that breaks criteria 1 to 3, 5 or 6 is
# rejected with an error that names the line number and the key. The generic
# value-character check (criterion 3) is shadowed by the stricter per-key
# patterns, so removing it changes no result and has no entry (an equivalent
# mutant); test_pins_value_characters_rejected still pins its behaviour.

SECURITY_RULES = [
    {
        "criteria": "3.8",
        "rule": "the error carries the line number and the key as attributes",
        "tests": [
            "test_pins_error_names_line_and_key_in_message",
            "test_pins_missing_key_rejected",
        ],
        "file": "image/alpine.py",
        "old": 'return PinsError(f"{where}: {message}", line=line, key=key)',
        "new": 'return PinsError(f"{where}: {message}", line=None, key=None)',
    },
    {
        "criteria": "3.8",
        "rule": "the error message names the line number",
        "tests": [
            "test_pins_error_names_line_and_key_in_message",
            "test_pins_missing_key_rejected",
        ],
        "file": "image/alpine.py",
        "old": 'where = f"{source}: line {line}"',
        "new": 'where = f"{source}"',
    },
    {
        "criteria": "3.8",
        "rule": "criterion 1: a file over 4,096 bytes is rejected",
        "tests": ["test_pins_size_limit_rejected"],
        "file": "image/alpine.py",
        "old": "if len(data) > PINS_MAX_BYTES:",
        "new": "if False:",
    },
    {
        "criteria": "3.8",
        "rule": "criterion 1: a carriage return is rejected",
        "tests": ["test_pins_line_ends_rejected"],
        "file": "image/alpine.py",
        "old": "if cr != -1:",
        "new": "if False:",
    },
    {
        "criteria": "3.8",
        "rule": "criterion 1: the last line must end in a newline",
        "tests": ["test_pins_line_ends_rejected"],
        "file": "image/alpine.py",
        "old": 'if data and not data.endswith(b"\\n"):',
        "new": "if False:",
    },
    {
        "criteria": "3.8",
        "rule": "criterion 1: the file must be valid UTF-8",
        "tests": ["test_pins_encoding_rejected"],
        "file": "image/alpine.py",
        "old": 'text = data.decode("utf-8")',
        "new": 'text = data.decode("utf-8", errors="replace")',
    },
    {
        "criteria": "3.8",
        "rule": "criterion 2: an unknown key is rejected",
        "tests": ["test_pins_unknown_key_rejected"],
        "file": "image/alpine.py",
        "old": "if key not in PIN_KEYS:",
        "new": "if False:",
    },
    {
        "criteria": "3.8",
        "rule": "criterion 2: a duplicate key is rejected",
        "tests": ["test_pins_duplicate_key_rejected"],
        "file": "image/alpine.py",
        "old": "if key in values:",
        "new": "if False:",
    },
    {
        "criteria": "3.8",
        "rule": "criterion 2: a missing key is rejected",
        "tests": ["test_pins_missing_key_rejected"],
        "file": "image/alpine.py",
        "old": "if key not in values:",
        "new": "if False:",
    },
    {
        "criteria": "3.8",
        "rule": "criterion 5: the minirootfs release must match the branch",
        "tests": ["test_pins_branch_minirootfs_mismatch_rejected"],
        "file": "image/alpine.py",
        "old": "if rootfs_match.group(1, 2) != branch_match.group(1, 2):",
        "new": "if False:",
    },
    {
        "criteria": "3.8",
        "rule": "criterion 6: a hash must be 64 lowercase hexadecimal digits",
        "tests": ["test_pins_hash_values_rejected"],
        "file": "image/alpine.py",
        "old": "if _SHA256_RE.fullmatch(values[key]) is None:",
        "new": "if False:",
    },
    # Requirement 6 criterion 7: a file already in dl/ goes through the same
    # verification as a fresh download, on bytes read from the file exactly once.
    {
        "criteria": "6.7",
        "rule": "a cached file is verified again, like a fresh download",
        "tests": [
            "test_fetch_verified_cache_hit_is_verified_again_and_not_downloaded",
            "test_fetch_verified_verification_failure_on_cached_file_removes_it_and_does_not_download",
        ],
        "file": "image/alpine.py",
        "old": "result = verify(data)",
        "new": "result = None if cached else verify(data)",
    },
    {
        "criteria": "6.7",
        "rule": "a cached file is read from disk exactly once",
        "tests": ["test_fetch_verified_reads_a_cached_file_exactly_once"],
        "file": "image/alpine.py",
        "old": "data = _read_capped(final, cache_name)  # the only read of this file",
        "new": "_read_capped(final, cache_name); data = _read_capped(final, cache_name)",
    },
    # Requirement 7 criterion 1: the shape of an Index_Archive.
    {
        "criteria": "7.1",
        "rule": "no byte may follow the second gzip stream",
        "tests": [
            "test_index_archive_with_bytes_after_the_second_stream_is_refused",
            "test_index_archive_with_three_gzip_streams_is_refused",
        ],
        "file": "image/alpine.py",
        "old": "if pos != len(data):",
        "new": "if False:",
    },
    {
        "criteria": "7.1",
        "rule": "the archive must hold two gzip streams, not fewer",
        "tests": ["test_index_archive_with_fewer_than_two_gzip_streams_is_refused"],
        "file": "image/alpine.py",
        "old": "if len(streams) < count:",
        "new": "if False:",
    },
    {
        "criteria": "7.1",
        "rule": "the signature member must be a regular file",
        "tests": ["test_index_signature_member_that_is_not_a_regular_file_is_refused"],
        "file": "image/alpine.py",
        "old": "if not signature_entry.regular or signature_entry.data is None:",
        "new": "if False:",
    },
    {
        "criteria": "7.1",
        "rule": "the content stream must hold exactly one APKINDEX member",
        "tests": ["test_index_content_stream_without_exactly_one_apkindex_member_is_refused"],
        "file": "image/alpine.py",
        "old": "if len(index_entries) != 1:",
        "new": "if False:",
    },
    # Requirement 7 criterion 3: the digest follows the member name prefix.
    {
        "criteria": "7.3",
        "rule": "the .SIGN.RSA256. prefix selects SHA-256",
        "tests": [
            "test_index_sha256_signature_under_the_rsa256_prefix_is_accepted",
            "test_index_sha1_signature_under_the_rsa256_prefix_is_refused",
        ],
        "file": "image/alpine.py",
        "old": '(".SIGN.RSA256.", "sha256")',
        "new": '(".SIGN.RSA256.", "sha1")',
    },
    {
        "criteria": "7.3",
        "rule": "any other prefix, such as .SIGN.DSA., is refused",
        "tests": ["test_index_unsupported_signature_prefixes_are_refused"],
        "file": "image/alpine.py",
        "old": '(".SIGN.RSA.", "sha1"))',
        "new": '(".SIGN.RSA.", "sha1"), (".SIGN.DSA.", "sha1"))',
    },
    # Requirement 7 criteria 4 and 5: the Key_Name is untrusted text.
    {
        "criteria": "7.4",
        "rule": "a Key_Name must match the key name pattern and the length limit",
        "tests": [
            "test_index_key_name_outside_the_name_pattern_is_refused",
            "test_index_key_name_of_256_bytes_is_refused_and_255_bytes_is_accepted",
        ],
        "file": "image/alpine.py",
        "old": "if not is_valid_key_name(key_name):",
        "new": "if False:",
    },
    {
        "criteria": "7.4",
        "rule": "a key file that is a symlink is refused",
        "tests": ["test_index_key_that_is_a_symlink_is_refused"],
        "file": "image/alpine.py",
        "old": (
            "os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)\n"
            "    except (FileNotFoundError, NotADirectoryError):"
        ),
        "new": (
            "os.O_RDONLY | os.O_NONBLOCK)\n"
            "    except (FileNotFoundError, NotADirectoryError):"
        ),
    },
    {
        "criteria": "7.5",
        "rule": "a Key_Name with a separator never opens a file outside Key_Dir",
        "tests": [
            "test_index_key_name_with_a_path_separator_is_refused_even_when_a_matching_key_is_there",
            "test_key_name_path_safety_property",
        ],
        "file": "image/alpine.py",
        "old": "if not is_valid_key_name(key_name):",
        "new": 'if not key_name.endswith(".pub"):',
    },
    # Requirement 7 criterion 7: how openssl is run and trusted.
    {
        "criteria": "7.7",
        "rule": "the exit status of openssl must be 0",
        "tests": ["test_index_openssl_result_other_than_exit_0_and_exactly_verified_ok_is_refused"],
        "file": "image/alpine.py",
        "old": "completed.returncode == 0 and completed.stdout == _OPENSSL_VERIFIED",
        "new": "completed.stdout == _OPENSSL_VERIFIED",
    },
    {
        "criteria": "7.7",
        "rule": "the output of openssl must be exactly Verified OK and a newline",
        "tests": ["test_index_openssl_result_other_than_exit_0_and_exactly_verified_ok_is_refused"],
        "file": "image/alpine.py",
        "old": "completed.returncode == 0 and completed.stdout == _OPENSSL_VERIFIED",
        "new": "completed.returncode == 0",
    },
    {
        "criteria": "7.7",
        "rule": "the signed bytes are the compressed bytes of the content stream",
        "tests": [
            "test_index_openssl_runs_with_the_exact_argument_list_and_the_signed_bytes_on_stdin",
            "test_index_changed_header_byte_of_the_content_stream_breaks_the_signature",
        ],
        "file": "image/alpine.py",
        "old": "content_stream.compressed",
        "new": "content_stream.content",
    },
    # Requirement 7 criterion 9: nothing is parsed before the signature is checked.
    {
        "criteria": "7.9",
        "rule": "the content stream is read only after the signature check succeeded",
        "tests": ["test_index_text_is_not_read_or_parsed_before_the_signature_check"],
        "file": "image/alpine.py",
        "old": "key_path = _locate_key(key_dir, key_name)",
        "new": (
            "_read_tar_entries(content_stream.content, want=lambda name: True); "
            "key_path = _locate_key(key_dir, key_name)"
        ),
    },
    # Requirement 8 criterion 2: strict index text.
    {
        "criteria": "8.2",
        "rule": "a line must have the form X:value",
        "tests": ["test_parse_index_text_line_without_a_field_letter_is_refused"],
        "file": "image/alpine.py",
        "old": "if _FIELD_START_RE.match(line) is None:",
        "new": "if False:",
    },
    {
        "criteria": "8.2",
        "rule": "a field letter may appear once in a record",
        "tests": ["test_parse_index_text_repeated_field_letter_is_refused"],
        "file": "image/alpine.py",
        "old": "if letter in fields:",
        "new": "if False:",
    },
    {
        "criteria": "8.2",
        "rule": "the index text must be valid UTF-8",
        "tests": ["test_parse_index_text_invalid_utf8_is_refused"],
        "file": "image/alpine.py",
        "old": 'text = bytes(text).decode("utf-8")',
        "new": 'text = bytes(text).decode("utf-8", errors="replace")',
    },
    # Requirement 9 criterion 1: exactly three complete gzip streams and nothing after them.
    {
        "criteria": "9.1",
        "rule": "no byte may follow the third gzip stream, even when the datahash covers it",
        "tests": [
            "test_apk_with_bytes_after_the_last_stream_is_refused_even_when_the_datahash_covers_them",
            "test_apk_with_four_streams_is_refused_even_when_the_datahash_covers_them",
        ],
        "file": "image/alpine.py",
        "old": "if data_end != len(data):",
        "new": "if False:",
    },
    {
        "criteria": "9.1",
        "rule": "the file must hold a third gzip stream after the control stream",
        "tests": ["test_apk_with_zero_one_or_two_streams_is_refused"],
        "file": "image/alpine.py",
        "old": "if control_end >= len(data):",
        "new": "if False:",
    },
    # Requirement 9 criterion 3: the control stream must match the index record.
    {
        "criteria": "9.3",
        "rule": "the SHA-1 of the compressed control stream must equal the C: field",
        "tests": ["test_apk_with_a_wrong_control_checksum_is_refused"],
        "file": "image/alpine.py",
        "old": "if control_checksum != record.C:",
        "new": "if False:",
    },
    # Requirement 9 criterion 4: exactly one Pkginfo with exactly one well-formed datahash line.
    {
        "criteria": "9.4",
        "rule": "a control tar with two .PKGINFO members is refused",
        "tests": ["test_apk_without_a_usable_pkginfo_is_refused"],
        "file": "image/alpine.py",
        "old": "if len(entries) > 1:",
        "new": "if False:",
    },
    {
        "criteria": "9.4",
        "rule": "a .PKGINFO with two datahash lines is refused",
        "tests": ["test_apk_without_a_usable_pkginfo_is_refused"],
        "file": "image/alpine.py",
        "old": "if len(lines) > 1:",
        "new": "if False:",
    },
    {
        "criteria": "9.4",
        "rule": "a datahash that is not 64 lowercase hexadecimal digits is refused",
        "tests": ["test_apk_without_a_usable_pkginfo_is_refused"],
        "file": "image/alpine.py",
        "old": 'rb"datahash = ([0-9a-f]{64})"',
        "new": 'rb"datahash = ([0-9a-fA-F]{63,64})"',
    },
    # Requirement 9 criterion 5: the data stream must match the datahash.
    {
        "criteria": "9.5",
        "rule": "the SHA-256 of the compressed data stream must equal the datahash",
        "tests": [
            "test_apk_with_a_swapped_data_stream_is_refused",
            "test_apk_with_a_data_stream_of_another_package_is_refused",
        ],
        "file": "image/alpine.py",
        "old": "if hashlib.sha256(memoryview(data)[control_end:]).hexdigest() != datahash:",
        "new": "if False:",
    },
    # Requirement 9 criterion 6: both hashes are checked before the data stream is inflated.
    {
        "criteria": "9.6",
        "rule": "the data stream is not inflated before the control checksum and the datahash passed",
        "tests": ["test_apk_data_stream_bomb_with_a_wrong_hash_fails_on_the_hash_not_on_inflation"],
        "file": "image/alpine.py",
        "old": "datahash = _pkginfo_datahash(control_tar)",
        "new": (
            '_apk_inflate(data, control_end, APK_STREAM_COUNT, "data")\n'
            "    datahash = _pkginfo_datahash(control_tar)"
        ),
    },
]


if __name__ == "__main__":
    unittest.main()
