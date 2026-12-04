"""Offline tests for the Member_Extractor in image/alpine.py (guest-image spec, tasks 8.2 and 13.1).

The file has these sections:

  1. Harness, copied from image/test_alpine.py and never imported (design
     decision DD-5).
  2. Member builders, the sandbox base class and a deliberately naive extractor.
     The naive extractor is the vacuity check of every escape test: the same
     member sequence, run without the protections, must really write outside
     the Destination_Root.
  3. Tests: names, types, escapes through symlinks, the four member kinds, hard
     links, collisions, modes, owner and group, the Destination_Root, and the
     tar converter members_from_tar.
  4. SECURITY_RULES, the Security_Rule_Register of this module.

Every escape test uses a sentinel file outside the Destination_Root and asserts
that it is unchanged and that no path was created outside the root.
"""

import contextlib
import gzip
import hashlib
import importlib.util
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
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import types
import unicodedata
import unittest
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
# 2. Builders, sandbox base class, naive extractor
# ===========================================================================

SENTINEL_BYTES = b"sentinel bytes that live outside the destination root\n"


def file_member(name, data=b"", mode=0o644):
    """A regular-file Member whose reader returns `data`."""
    return alpine.Member(name, "file", mode, size=len(data), reader=lambda: data)


def dir_member(name, mode=0o755):
    return alpine.Member(name, "dir", mode)


def symlink_member(name, target):
    return alpine.Member(name, "symlink", 0o777, linkname=target)


def link_member(name, target, mode=0o644):
    return alpine.Member(name, "link", mode, linkname=target)


def lstat_or_none(path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def naive_extract(root, members):
    """Extract `members` below `root` with no protection at all (the vacuity check).

    Names are joined to the root and every operation follows symlinks, the way
    a plain `open(os.path.join(root, name), "wb")` does. Errors are ignored so
    that the whole sequence is tried. This is the attack the extractor must stop.
    """
    for member in members:
        path = os.path.join(root, member.name)
        try:
            if member.kind == "dir":
                os.makedirs(path, exist_ok=True)
            elif member.kind == "file":
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as handle:
                    handle.write(member.reader() if member.reader else b"")
            elif member.kind == "symlink":
                os.makedirs(os.path.dirname(path), exist_ok=True)
                if os.path.lexists(path):
                    os.unlink(path)
                os.symlink(member.linkname, path)
            elif member.kind == "link":
                shutil.copyfile(os.path.join(root, member.linkname), path)
        except OSError:
            pass


class ExtractTestCase(HermeticTestCase):
    """Base class: a Destination_Root `dest` beside a directory `outside` with a sentinel.

    `outside` is a sibling of `dest`, so the target `../outside` of a symlink
    in `dest` really leads to it.
    """

    def setUp(self):
        super().setUp()
        self.forbid_processes()  # extraction starts no process
        self.dest = self.make_dir("dest")
        self.outside = self.make_dir("outside")
        self.sentinel = write_file(os.path.join(self.outside, "sentinel"), SENTINEL_BYTES, 0o644)
        self.outside_before = snapshot_tree(self.outside)
        self.outside_mode = stat.S_IMODE(os.stat(self.outside).st_mode)
        self.roots = {"dest"}  # names of the directories this test made next to `outside`

    def fresh_root(self, label):
        """Another Destination_Root, a sibling of `outside`, so `../outside` still leads there."""
        name = "dest-" + re.sub(r"[^A-Za-z0-9]+", "-", label)
        self.roots.add(name)
        return self.make_dir(name)

    def extract(self, *members, root=None):
        for member in members:
            alpine.extract_member(self.dest if root is None else root, member)

    def assert_confined(self):
        """The sentinel is unchanged and nothing exists outside the Destination_Root."""
        self.assertEqual(read_file(self.sentinel), SENTINEL_BYTES)
        self.assertEqual(snapshot_tree(self.outside), self.outside_before)
        self.assertEqual(stat.S_IMODE(os.stat(self.outside).st_mode), self.outside_mode)
        self.assertEqual(set(os.listdir(self.tmp)) - self.roots, {"outside"})
        self.assertEqual(sorted(os.listdir(self.root)), ["env", "work"])
        self.assertFalse(os.path.lexists("/outside"))

    def assert_text_is_escaped(self, text):
        self.assertTrue(text.isascii() and text.isprintable(), ascii(text))

    def refuse(self, member, expect=None, root=None):
        """extract_member raises ExtractionError with an escaped message; return the text."""
        with self.assertRaises(alpine.ExtractionError) as caught:
            alpine.extract_member(self.dest if root is None else root, member)
        text = str(caught.exception)
        self.assert_text_is_escaped(text)
        if expect is not None:
            self.assertIn(expect, text)
        self.assert_confined()
        return text

    def tree(self, root=None):
        return snapshot_tree(self.dest if root is None else root)

    def paths(self, root=None):
        return [entry[0] for entry in self.tree(root)]

    def mode_of(self, *parts, root=None):
        return stat.S_IMODE(os.lstat(os.path.join(self.dest if root is None else root, *parts)).st_mode)

    def prove_the_attack_is_real(self, members, attacked_path):
        """Vacuity check: run the sequence without protection; `attacked_path` must change.

        Runs in a new root and ends the test's use of the sentinel, so call it
        last. It restores nothing: the sentinel is changed on purpose.
        """
        naive = self.fresh_root("naive")
        naive_extract(naive, members)
        self.assertTrue(os.path.lexists(attacked_path), "the unprotected run did not reach the target")
        if attacked_path == self.sentinel:
            self.assertNotEqual(read_file(self.sentinel), SENTINEL_BYTES)


# ===========================================================================
# 3. Tests
# ===========================================================================


class HarnessAndBuildersTests(ExtractTestCase):
    """The helpers themselves: a guard against a vacuous suite."""

    def test_sandbox_naive_extractor_writes_through_a_symlink(self):
        members = [symlink_member("link", self.outside), file_member("link/sentinel", b"overwritten")]
        naive_extract(self.dest, members)
        self.assertEqual(read_file(self.sentinel), b"overwritten")

    def test_sandbox_relative_target_leads_to_the_sentinel_directory(self):
        os.symlink("../outside", os.path.join(self.dest, "rel"))
        self.assertEqual(os.path.realpath(os.path.join(self.dest, "rel")), os.path.realpath(self.outside))

    def test_sandbox_assert_confined_detects_a_change(self):
        self.assert_confined()
        write_file(os.path.join(self.outside, "extra"), b"x")
        with self.assertRaises(AssertionError):
            self.assert_confined()
        os.unlink(os.path.join(self.outside, "extra"))
        write_file(self.sentinel, b"changed")
        with self.assertRaises(AssertionError):
            self.assert_confined()
        write_file(self.sentinel, SENTINEL_BYTES)
        os.mkdir(os.path.join(self.tmp, "stray"))
        with self.assertRaises(AssertionError):
            self.assert_confined()


class PositiveControlTests(ExtractTestCase):
    """A valid member sequence is written with the right bytes, modes and targets (21.2)."""

    def test_extract_member_valid_sequence_is_written_with_bytes_modes_and_targets(self):
        members = [
            dir_member("usr", 0o755),
            dir_member("usr/bin", 0o755),
            file_member("usr/bin/tool", b"#!/bin/sh\necho tool\n", 0o755),
            file_member("etc/app.conf", b"key = value\n", 0o600),
            symlink_member("bin", "usr/bin"),
            symlink_member("usr/bin/sh", "/bin/busybox"),
            symlink_member("dangling", "nowhere/at/all"),
            link_member("usr/bin/tool2", "usr/bin/tool", 0o700),
            dir_member("var/empty", 0o555),
        ]
        self.extract(*members)
        alpine.apply_directory_modes(self.dest)
        root = self.dest
        self.assertEqual(read_file(os.path.join(root, "usr/bin/tool")), b"#!/bin/sh\necho tool\n")
        self.assertEqual(read_file(os.path.join(root, "etc/app.conf")), b"key = value\n")
        self.assertEqual(read_file(os.path.join(root, "usr/bin/tool2")), b"#!/bin/sh\necho tool\n")
        self.assertEqual(self.mode_of("usr/bin/tool"), 0o755)
        self.assertEqual(self.mode_of("etc/app.conf"), 0o600)
        self.assertEqual(self.mode_of("usr/bin/tool2"), 0o700)
        self.assertEqual(self.mode_of("usr"), 0o755)
        self.assertEqual(self.mode_of("etc"), 0o755)  # an ancestor that was never named
        self.assertEqual(self.mode_of("var/empty"), 0o555)
        self.assertEqual(os.readlink(os.path.join(root, "bin")), "usr/bin")
        self.assertEqual(os.readlink(os.path.join(root, "usr/bin/sh")), "/bin/busybox")
        self.assertEqual(os.readlink(os.path.join(root, "dangling")), "nowhere/at/all")
        for kind_path in ("usr/bin/tool", "usr/bin/tool2", "etc/app.conf"):
            self.assertEqual(os.lstat(os.path.join(root, kind_path)).st_nlink, 1, kind_path)
        self.assert_confined()

    def test_extract_member_a_second_extraction_replaces_files_and_keeps_directories(self):
        self.extract(file_member("d/f", b"one"), file_member("d/keep", b"keep"))
        self.extract(file_member("d/f", b"two, longer"), dir_member("d", 0o755))
        self.assertEqual(read_file(os.path.join(self.dest, "d/f")), b"two, longer")
        self.assertEqual(read_file(os.path.join(self.dest, "d/keep")), b"keep")

    def test_extract_member_nothing_is_started_or_downloaded(self):
        self.extract(file_member("f", b"x"))
        self.assertEqual((self.process_attempts, self.network_attempts, self.download_calls), ([], [], []))


class NameTests(ExtractTestCase):
    """Names are normalized and checked before anything is touched (requirement 10.1)."""

    BAD_NAMES = [
        ("absolute", "/etc/passwd", "absolute path"),
        ("root", "/", "absolute path"),
        ("absolute after ./", ".//etc/passwd", "absolute path"),
        ("dot-dot", "..", "'..' path component"),
        ("leading dot-dot", "../x", "'..' path component"),
        ("middle dot-dot", "a/../b", "'..' path component"),
        ("trailing dot-dot", "a/..", "'..' path component"),
        ("deep dot-dot", "a/b/../../../outside/x", "'..' path component"),
        ("empty component", "a//b", "empty path component"),
        ("dot component", "a/./b", "'.' path component"),
        ("NUL", "a\x00b", "NUL byte"),
        ("NUL at the end", "name\x00", "NUL byte"),
        ("component of 256 bytes", "a/" + "x" * 256, "component longer than 255 bytes"),
        ("component of 256 bytes in UTF-8", "\u00e9" * 128, "component longer than 255 bytes"),
    ]

    def member_of_kind(self, kind, name):
        return {
            "file": file_member(name, b"x"),
            "dir": dir_member(name),
            "symlink": symlink_member(name, "target"),
            "link": link_member(name, "source"),
        }[kind]

    def test_extract_member_bad_name_is_refused_for_every_member_kind_and_writes_nothing(self):
        for label, name, expect in self.BAD_NAMES:
            for kind in ("file", "dir", "symlink", "link"):
                with self.subTest(label, kind=kind):
                    self.refuse(self.member_of_kind(kind, name), expect=expect)
                    self.assertEqual(self.tree(), [])

    def test_extract_member_bad_hard_link_name_is_refused(self):
        self.extract(file_member("src", b"x"))
        before = self.tree()
        for label, name, expect in self.BAD_NAMES:
            with self.subTest(label):
                self.refuse(link_member("copy", name), expect=expect)
                self.assertEqual(self.tree(), before)
        for name in ("", ".", "./"):
            with self.subTest("hard link to the root", name=name):
                self.refuse(link_member("copy", name), expect="names the destination root")
        self.assertEqual(self.tree(), before)

    def test_extract_member_name_that_is_not_text_is_refused(self):
        for name in (b"file", None, 5, ["a"]):
            with self.subTest(name=repr(name)):
                member = alpine.Member(name, "file", 0o644, size=0)
                self.refuse(member, expect="is not text")
        self.assertEqual(self.tree(), [])

    def test_extract_member_name_of_255_bytes_is_accepted_and_256_is_not(self):
        self.extract(file_member("x" * 255, b"ok"))
        self.extract(file_member("\u00e9" * 127 + "e", b"ok"))  # 254 + 1 bytes
        self.assertEqual(len(self.paths()), 2)
        self.refuse(file_member("x" * 256, b"no"), expect="component longer than 255 bytes")

    def test_extract_member_leading_dot_slash_and_trailing_slash_are_removed(self):
        self.extract(file_member("./a", b"1"), file_member("././b", b"2"), dir_member("c/"))
        self.extract(dir_member("./d/"), file_member("./d/e", b"3"))
        self.assertEqual(self.paths(), ["a", "b", "c", "d", "d/e"])
        self.assertEqual(read_file(os.path.join(self.dest, "d/e")), b"3")

    def test_extract_member_empty_and_dot_names_are_skipped(self):
        root_mode = stat.S_IMODE(os.lstat(self.dest).st_mode)
        for name in ("", ".", "./", "././", "./."):
            with self.subTest(name=name):
                for member in (
                    file_member(name, b"x"),
                    dir_member(name, 0o700),
                    symlink_member(name, "t"),
                ):
                    alpine.extract_member(self.dest, member)
        self.assertEqual(self.tree(), [])
        self.assertEqual(stat.S_IMODE(os.lstat(self.dest).st_mode), root_mode)

    def test_extract_member_error_text_shows_control_characters_and_non_ascii_escaped(self):
        name = "bad\x1b[31m\u00e9/../x"
        text = self.refuse(file_member(name, b"x"), expect="\\x1b[31m\\xe9")
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u00e9", text)
        long_name = "/" + "\u202e" * 2000
        text = self.refuse(file_member(long_name, b"x"))
        self.assertLess(len(text), 1200)  # the escaped name is cut

    def test_extract_member_name_that_is_not_encodable_is_refused(self):
        self.refuse(file_member("lone\ud800surrogate", b"x"), expect="cannot be written as a file name")
        self.assertEqual(self.tree(), [])


class TypeTests(ExtractTestCase):
    """Only files, directories, symlinks and hard links are accepted (requirement 10.2)."""

    def test_extract_member_device_fifo_and_other_types_are_refused(self):
        for kind in ("chardev", "blockdev", "device", "fifo", "socket", "contiguous", "sparse", "", "FILE", 5, None):
            with self.subTest(kind=repr(kind)):
                member = alpine.Member("node", kind, 0o666)
                text = self.refuse(member, expect="unsupported type")
                self.assertIn("file, dir, symlink, link", text)
        self.assertEqual(self.tree(), [])

    def test_extract_member_unsupported_type_is_refused_before_the_name_is_looked_at(self):
        self.refuse(alpine.Member("../escape", "fifo", 0o644), expect="unsupported type")

    def test_extract_member_the_four_supported_types_are_the_member_kinds(self):
        self.assertEqual(sorted(alpine.MEMBER_KINDS), ["dir", "file", "link", "symlink"])


class EscapeTests(ExtractTestCase):
    """No write, read or removal goes through a symlink (requirements 10.3 and 21.10)."""

    def below(self, kind, name):
        """A second member that lies below the symlink `link`, one for each member kind."""
        return {
            "file": file_member(name, b"pwned"),
            "directory": dir_member(name),
            "symlink": symlink_member(name, "elsewhere"),
            "hard link": link_member(name, "member-source"),
        }[kind]

    def targets(self):
        """(label, target text, whether the target really leads to `outside`)."""
        return [
            ("absolute path of the outside directory", self.outside, True),
            ("relative target ../outside", "../outside", True),
            ("target /outside", "/outside", False),  # nothing can be created at /outside
        ]

    def test_extract_member_member_below_a_symlink_to_outside_is_refused(self):
        for label, target, real in self.targets():
            for kind in ("file", "directory", "symlink", "hard link"):
                with self.subTest(label, kind=kind):
                    root = self.fresh_root(f"{label[:8]}-{kind}")
                    alpine.extract_member(root, file_member("member-source", b"s"))
                    alpine.extract_member(root, symlink_member("link", target))
                    text = self.refuse(self.below(kind, "link/pwned"), expect="is a symlink", root=root)
                    self.assertIn("refusing to extract through it", text)
                    self.assertFalse(os.path.lexists(os.path.join(root, "link", "pwned")))
                    self.assertEqual(sorted(os.listdir(root)), ["link", "member-source"])

    def test_extract_member_deeper_member_below_a_symlink_is_refused_and_no_directory_is_made(self):
        self.extract(symlink_member("link", self.outside))
        for name in ("link/a/b/c", "link/a", "link/sentinel/x"):
            with self.subTest(name):
                self.refuse(file_member(name, b"x"), expect="is a symlink")
        self.assertEqual(self.paths(), ["link"])

    def test_extract_member_symlink_that_exists_before_the_extraction_is_refused(self):
        os.symlink(self.outside, os.path.join(self.dest, "link"))
        os.symlink("../outside", os.path.join(self.dest, "rel"))
        os.makedirs(os.path.join(self.dest, "a"))
        os.symlink(self.outside, os.path.join(self.dest, "a", "b"))
        for name in ("link/sentinel", "link/new", "rel/new", "a/b/c/d", "a/b/new"):
            for member in (file_member(name, b"pwned"), dir_member(name), symlink_member(name, "t")):
                with self.subTest(name, kind=member.kind):
                    self.refuse(member, expect="is a symlink")

    def test_extract_member_symlink_from_an_earlier_run_is_not_forgotten(self):
        """The refusal reads the disk: a fresh process state (no memory of earlier members)."""
        self.extract(symlink_member("link", self.outside))
        alpine._ROOT_STATES.clear()  # what a new process would remember: nothing
        self.refuse(file_member("link/sentinel", b"pwned"), expect="is a symlink")

    def test_extract_member_symlink_to_a_directory_inside_the_root_is_refused(self):
        self.extract(dir_member("real"), symlink_member("inner", "real"))
        self.refuse(file_member("inner/file", b"x"), expect="is a symlink")
        self.refuse(dir_member("inner/sub"), expect="is a symlink")
        self.assertEqual(self.paths(), ["inner", "real"])

    def test_extract_member_dangling_symlink_is_refused_and_its_target_is_not_created(self):
        self.extract(symlink_member("dangling", "nowhere/deeper"))
        self.refuse(file_member("dangling/x", b"x"), expect="is a symlink")
        self.refuse(dir_member("dangling/y"), expect="is a symlink")
        self.assertEqual(self.paths(), ["dangling"])
        self.assertFalse(os.path.lexists(os.path.join(self.dest, "nowhere")))

    def test_extract_member_symlink_chain_is_not_followed(self):
        self.extract(symlink_member("one", "two"), symlink_member("two", self.outside))
        self.refuse(file_member("one/sentinel", b"pwned"), expect="is a symlink")
        self.refuse(file_member("two/sentinel", b"pwned"), expect="is a symlink")

    def test_extract_member_symlink_error_names_the_path_in_ascii(self):
        self.extract(symlink_member("l\x1b\u00e9", self.outside))
        text = self.refuse(file_member("l\x1b\u00e9/x", b"x"), expect="is a symlink")
        self.assertIn("l\\x1b\\xe9", text)

    def test_extract_member_every_escape_is_a_real_attack_without_the_protection(self):
        """Vacuity check: the same sequences write outside when nothing protects the root."""
        for label, target, real in self.targets():
            if not real:
                continue
            with self.subTest(label):
                before = read_file(self.sentinel)
                naive = self.fresh_root("naive-" + label[:8])
                naive_extract(
                    naive, [symlink_member("link", target), file_member("link/sentinel", b"overwritten")]
                )
                self.assertEqual(read_file(self.sentinel), b"overwritten")
                write_file(self.sentinel, before)
                naive = self.fresh_root("naive2-" + label[:8])
                naive_extract(naive, [symlink_member("link", target), file_member("link/created", b"x")])
                self.assertTrue(os.path.exists(os.path.join(self.outside, "created")))
                os.unlink(os.path.join(self.outside, "created"))
        self.assert_confined()


class FileMemberTests(ExtractTestCase):
    """Regular-file members (requirements 10.5 and 10.6)."""

    def test_extract_member_leaf_symlink_to_an_outside_file_is_replaced_without_writing_through(self):
        for how in ("member", "disk"):
            with self.subTest(how):
                root = self.fresh_root("leaf-" + how)
                if how == "member":
                    alpine.extract_member(root, symlink_member("leaf", self.sentinel))
                else:
                    os.symlink(self.sentinel, os.path.join(root, "leaf"))
                self.assertTrue(os.path.islink(os.path.join(root, "leaf")))
                alpine.extract_member(root, file_member("leaf", b"replacement", 0o640))
                info = os.lstat(os.path.join(root, "leaf"))
                self.assertTrue(stat.S_ISREG(info.st_mode))
                self.assertEqual(read_file(os.path.join(root, "leaf")), b"replacement")
                self.assertEqual(stat.S_IMODE(info.st_mode), 0o640)
                self.assertEqual(info.st_nlink, 1)
                self.assert_confined()

    def test_extract_member_leaf_is_created_exclusively_and_never_through_a_symlink(self):
        """If the old entry is still there when the file is created (a race), creation fails."""
        os.symlink(self.sentinel, os.path.join(self.dest, "leaf"))
        real_unlink = os.unlink

        def unlink_all_but_leaf(path, *args, **kwargs):
            if path == "leaf":
                return None  # the symlink is "recreated" by the race: it is still there
            return real_unlink(path, *args, **kwargs)

        with mock.patch.object(os, "unlink", unlink_all_but_leaf):
            with self.assertRaises(OSError):
                alpine.extract_member(self.dest, file_member("leaf", b"through the link"))
        self.assertTrue(os.path.islink(os.path.join(self.dest, "leaf")))
        self.assert_confined()

    def test_extract_member_existing_file_is_replaced_even_when_read_only(self):
        self.extract(file_member("f", b"old", 0o444))
        self.extract(file_member("f", b"new", 0o644))
        self.assertEqual(read_file(os.path.join(self.dest, "f")), b"new")
        self.assertEqual(self.mode_of("f"), 0o644)

    def test_extract_member_read_only_member_can_still_be_written(self):
        self.extract(file_member("f", b"data", 0o444), file_member("g", b"data", 0o400))
        self.assertEqual((self.mode_of("f"), self.mode_of("g")), (0o444, 0o400))
        self.assertEqual(read_file(os.path.join(self.dest, "f")), b"data")

    def test_extract_member_existing_directory_at_the_destination_is_refused_and_kept(self):
        self.extract(file_member("d/child", b"keep"), dir_member("d/sub"))
        before = self.tree()
        self.refuse(file_member("d", b"x"), expect="existing directory")
        self.refuse(symlink_member("d", "t"), expect="existing directory")
        self.refuse(link_member("d", "d/child"), expect="existing directory")
        self.assertEqual(self.tree(), before)

    def test_extract_member_short_data_is_refused_and_leaves_no_partial_file(self):
        member = alpine.Member("short", "file", 0o644, size=10, reader=lambda: b"abc")
        text = self.refuse(member, expect="yields 3 bytes but declares 10")
        self.assertNotIn("abc", text)
        self.assertEqual(self.tree(), [])

    def test_extract_member_long_data_and_wrong_declared_sizes_are_refused(self):
        cases = {
            "more bytes than declared": alpine.Member("f", "file", 0o644, size=2, reader=lambda: b"abcd"),
            "bytes with size 0": alpine.Member("f", "file", 0o644, size=0, reader=lambda: b"abc"),
            "no reader with a size": alpine.Member("f", "file", 0o644, size=4),
            "negative size": alpine.Member("f", "file", 0o644, size=-1, reader=lambda: b""),
            "size that is not a number": alpine.Member("f", "file", 0o644, size="3", reader=lambda: b"abc"),
            "reader that returns text": alpine.Member("f", "file", 0o644, size=3, reader=lambda: "abc"),
        }
        for label, member in cases.items():
            with self.subTest(label):
                self.refuse(member)
                self.assertEqual(self.tree(), [])

    def test_extract_member_short_data_creates_no_directory_below_the_root_either(self):
        member = alpine.Member("a/b/short", "file", 0o644, size=10, reader=lambda: b"abc")
        self.refuse(member, expect="declares 10")
        self.assertEqual(self.tree(), [])

    def test_extract_member_failed_write_removes_the_partial_file(self):
        real_write = os.write
        calls = []

        def failing_write(fd, data):
            calls.append(len(data))
            if len(calls) == 2:
                raise OSError(28, "No space left on device")
            return real_write(fd, data[:4])  # a short write, so a second call follows

        with mock.patch.object(os, "write", failing_write):
            with self.assertRaises(OSError):
                alpine.extract_member(self.dest, file_member("big", b"0123456789abcdef"))
        self.assertGreaterEqual(len(calls), 2)
        self.assertEqual(self.tree(), [])

    def test_extract_member_file_mode_keeps_the_low_12_bits_only(self):
        for mode, expected in [
            (0o644, 0o644), (0o755, 0o755), (0o600, 0o600), (0o444, 0o444),
            (0o4755, 0o4755), (0o100755, 0o755), (0o170644, 0o644),
        ]:
            with self.subTest(mode=oct(mode)):
                name = f"f{mode:o}"
                self.extract(file_member(name, b"x", mode))
                self.assertEqual(self.mode_of(name), expected)

    def test_extract_member_file_modes_do_not_depend_on_the_process_umask(self):
        for umask in (0o000, 0o022, 0o077, 0o277):
            old = os.umask(umask)
            try:
                self.extract(file_member(f"u{umask:o}", b"x", 0o664))
            finally:
                os.umask(old)
            self.assertEqual(self.mode_of(f"u{umask:o}"), 0o664, oct(umask))


class SymlinkMemberTests(ExtractTestCase):
    """Symlink members keep their target text and are never followed (requirement 10.8)."""

    def test_extract_member_symlink_target_text_is_kept_unchanged(self):
        targets = [
            "/bin/busybox", "/", "dangling/target", "../../../etc/passwd", "a", "./a/./b/",
            "with space", "tab\there", "new\nline", "\u00e9\u4e2d", "x" * 1000, "..", ".", "//double",
        ]
        for index, target in enumerate(targets):
            with self.subTest(target=ascii(target[:40])):
                self.extract(symlink_member(f"link{index}", target))
                self.assertEqual(os.readlink(os.path.join(self.dest, f"link{index}")), target)
        self.assert_confined()

    def test_extract_member_symlink_is_not_followed_when_it_is_created_or_replaced(self):
        self.extract(symlink_member("l", self.sentinel))
        self.extract(symlink_member("l", "other"))
        self.assertEqual(os.readlink(os.path.join(self.dest, "l")), "other")
        self.extract(file_member("f", b"x"))
        self.extract(symlink_member("f", "now-a-link"))
        self.assertEqual(os.readlink(os.path.join(self.dest, "f")), "now-a-link")
        self.assert_confined()

    def test_extract_member_empty_or_nul_symlink_target_is_refused(self):
        for label, target, expect in [
            ("empty", "", "target is empty"),
            ("NUL", "a\x00b", "NUL byte"),
            ("NUL only", "\x00", "NUL byte"),
            ("none", None, "target is empty"),
            ("bytes", b"x", "target is empty"),
            ("surrogate", "a\ud800b", "cannot be written as a file name"),
        ]:
            with self.subTest(label):
                self.refuse(alpine.Member("l", "symlink", 0o777, linkname=target), expect=expect)
        self.assertEqual(self.tree(), [])

    def test_extract_member_symlink_over_an_existing_directory_is_refused(self):
        self.extract(file_member("d/child", b"keep"))
        self.refuse(symlink_member("d", "t"), expect="existing directory")
        self.assertEqual(read_file(os.path.join(self.dest, "d/child")), b"keep")


class DirectoryMemberTests(ExtractTestCase):
    """Directory members (requirement 10.7) and the Destination_Root (requirement 10.4)."""

    def test_extract_member_existing_real_directory_is_accepted_with_its_contents(self):
        self.extract(file_member("d/child", b"keep"))
        self.extract(dir_member("d", 0o700))
        self.assertEqual(read_file(os.path.join(self.dest, "d/child")), b"keep")
        alpine.apply_directory_modes(self.dest)
        self.assertEqual(self.mode_of("d"), 0o700)

    def test_extract_member_directory_over_a_symlink_or_a_file_is_refused(self):
        self.extract(symlink_member("l", self.outside), file_member("f", b"x"))
        self.refuse(dir_member("l"), expect="existing symlink")
        self.refuse(dir_member("f"), expect="exists and is not a directory")
        self.extract(symlink_member("m", "real"), dir_member("real"))
        self.refuse(dir_member("m"), expect="existing symlink")
        self.assertTrue(os.path.islink(os.path.join(self.dest, "l")))
        self.assertEqual(read_file(os.path.join(self.dest, "f")), b"x")

    def test_extract_member_ancestor_that_is_a_file_is_refused(self):
        self.extract(file_member("a", b"file"))
        for member in (file_member("a/b", b"x"), dir_member("a/b"), symlink_member("a/b", "t")):
            with self.subTest(kind=member.kind):
                self.refuse(member, expect="exists and is not a directory")
        self.assertEqual(read_file(os.path.join(self.dest, "a")), b"file")

    def test_extract_member_missing_ancestors_are_created_with_mode_0755(self):
        for umask in (0o077, 0o000, 0o277):
            old = os.umask(umask)
            try:
                self.extract(file_member(f"u{umask:o}/x/y/z", b"data", 0o600))
            finally:
                os.umask(old)
            for sub in ("", "/x", "/x/y"):
                self.assertEqual(self.mode_of(f"u{umask:o}{sub}"), 0o755, f"{oct(umask)} {sub}")

    def test_extract_member_missing_root_is_refused(self):
        missing = os.path.join(self.tmp, "no-such-root")
        with self.assertRaises(alpine.ExtractionError) as caught:
            alpine.extract_member(missing, file_member("f", b"x"))
        self.assertIn("does not exist", str(caught.exception))
        self.assertFalse(os.path.lexists(missing))
        with self.assertRaises(alpine.ExtractionError):
            alpine.apply_directory_modes(missing)

    def test_extract_member_root_that_is_a_symlink_is_refused(self):
        link = os.path.join(self.tmp, "root-link")
        self.roots.add("root-link")
        os.symlink(self.outside, link)
        for path in (link, link + "/"):
            for member in (file_member("f", b"x"), dir_member("d"), symlink_member("s", "t")):
                with self.subTest(path=path[-6:], kind=member.kind):
                    with self.assertRaises(alpine.ExtractionError) as caught:
                        alpine.extract_member(path, member)
                    self.assertIn("is a symlink", str(caught.exception))
            with self.assertRaises(alpine.ExtractionError):
                alpine.apply_directory_modes(path)
        self.assert_confined()

    def test_extract_member_root_that_is_not_a_directory_is_refused(self):
        self.roots.add("root-file")
        path = write_file(os.path.join(self.tmp, "root-file"), b"file")
        with self.assertRaises(alpine.ExtractionError) as caught:
            alpine.extract_member(path, file_member("f", b"x"))
        self.assertIn("is not a directory", str(caught.exception))
        self.assertEqual(read_file(path), b"file")

    def test_extract_member_root_may_be_given_as_a_path_object_or_with_a_trailing_slash(self):
        alpine.extract_member(pathlib.Path(self.dest), file_member("a", b"1"))
        alpine.extract_member(self.dest + "/", file_member("b", b"2"))
        self.assertEqual(self.paths(), ["a", "b"])


class HardLinkTests(ExtractTestCase):
    """Hard-link members become independent copies (requirements 10.9 and 21.11)."""

    def test_extract_member_hard_link_is_an_independent_copy_with_the_members_mode(self):
        self.extract(file_member("bin/tool", b"tool bytes", 0o755))
        self.extract(link_member("bin/tool2", "bin/tool", 0o700), link_member("c", "./bin/tool/", 0o600))
        first, second = (os.lstat(os.path.join(self.dest, name)) for name in ("bin/tool", "bin/tool2"))
        third = os.lstat(os.path.join(self.dest, "c"))
        for name in ("bin/tool", "bin/tool2", "c"):
            self.assertEqual(os.lstat(os.path.join(self.dest, name)).st_nlink, 1, name)
            self.assertEqual(read_file(os.path.join(self.dest, name)), b"tool bytes")
        self.assertEqual(len({first.st_ino, second.st_ino, third.st_ino}), 3)
        self.assertEqual((stat.S_IMODE(second.st_mode), stat.S_IMODE(third.st_mode)), (0o700, 0o600))
        self.assertEqual(stat.S_IMODE(first.st_mode), 0o755)
        write_file(os.path.join(self.dest, "bin/tool2"), b"changed")  # an independent file
        self.assertEqual(read_file(os.path.join(self.dest, "bin/tool")), b"tool bytes")

    def test_extract_member_hard_link_to_an_absent_file_is_refused_and_creates_nothing(self):
        self.refuse(link_member("x", "absent"), expect="hard link source 'absent' does not exist")
        self.refuse(link_member("x", "no/such/dir/file"), expect="does not exist")
        self.assertEqual(self.tree(), [])

    def test_extract_member_hard_link_to_a_directory_is_refused(self):
        self.extract(dir_member("d"), file_member("d/child", b"x"))
        before = self.tree()
        self.refuse(link_member("x", "d"), expect="is not a regular file")
        self.assertEqual(self.tree(), before)

    def test_extract_member_hard_link_to_a_file_below_a_symlink_is_refused(self):
        self.extract(symlink_member("link", self.outside))
        before = self.tree()
        self.refuse(link_member("x", "link/sentinel"), expect="is a symlink")
        self.assertEqual(self.tree(), before)
        for name in os.listdir(self.dest):
            path = os.path.join(self.dest, name)
            if not os.path.islink(path):
                self.assertNotEqual(read_file(path), SENTINEL_BYTES)

    def test_extract_member_hard_link_to_a_symlink_is_refused_and_does_not_read_its_target(self):
        self.extract(symlink_member("leaf", self.sentinel), symlink_member("rel", "../outside/sentinel"))
        for source in ("leaf", "rel"):
            with self.subTest(source):
                self.refuse(link_member("copy", source), expect="is a symlink, not a regular file")
                self.assertFalse(os.path.lexists(os.path.join(self.dest, "copy")))

    def test_extract_member_hard_link_source_is_read_before_the_tree_is_changed(self):
        self.refuse(link_member("new/dir/copy", "absent"), expect="does not exist")
        self.assertEqual(self.tree(), [])

    def test_extract_member_hard_link_over_an_existing_file_replaces_it(self):
        self.extract(file_member("src", b"source"), file_member("copy", b"old"))
        self.extract(link_member("copy", "src", 0o600))
        self.assertEqual(read_file(os.path.join(self.dest, "copy")), b"source")
        self.assertEqual(os.lstat(os.path.join(self.dest, "copy")).st_nlink, 1)

    def test_extract_member_hard_link_is_a_real_attack_without_the_protection(self):
        """Vacuity check: a plain copy of `link/sentinel` reads the outside file."""
        naive = self.fresh_root("naive-link")
        naive_extract(naive, [symlink_member("link", self.outside), link_member("copy", "link/sentinel")])
        self.assertEqual(read_file(os.path.join(naive, "copy")), SENTINEL_BYTES)


class CollisionTests(ExtractTestCase):
    """Two names that differ only by case or normalization collide (requirements 10.12, 21.11)."""

    NFC = "caf\u00e9"
    NFD = "cafe\u0301"

    def test_extract_member_names_that_differ_only_by_case_collide(self):
        pairs = [("File", "file"), ("file", "FILE"), ("Stra\u00dfe", "STRASSE"), ("\u00c9", "\u00e9")]
        for index, (first, second) in enumerate(pairs):
            with self.subTest(first=ascii(first), second=ascii(second)):
                root = self.fresh_root(f"case-{index}")
                alpine.extract_member(root, file_member(first, b"first"))
                with self.assertRaises(alpine.ExtractionError) as caught:
                    alpine.extract_member(root, file_member(second, b"second"))
                text = str(caught.exception)
                self.assert_text_is_escaped(text)
                self.assertIn(ascii(first), text)
                self.assertIn(ascii(second), text)
                self.assertEqual(os.listdir(root), [first])
                self.assertEqual(read_file(os.path.join(root, first)), b"first")

    def test_extract_member_names_that_differ_only_by_unicode_normalization_collide(self):
        pairs = [
            (self.NFC, self.NFD), (self.NFD, self.NFC), (self.NFC.upper(), self.NFD),
            ("\u212b", "\u00c5"),  # ANGSTROM SIGN and A WITH RING ABOVE
            ("\ufb01", "FI"),  # a ligature folds to two letters
        ]
        for index, (first, second) in enumerate(pairs):
            with self.subTest(first=ascii(first), second=ascii(second)):
                root = self.fresh_root(f"nfc-{index}")
                alpine.extract_member(root, file_member(first, b"first"))
                with self.assertRaises(alpine.ExtractionError) as caught:
                    alpine.extract_member(root, file_member(second, b"second"))
                text = str(caught.exception)
                self.assert_text_is_escaped(text)
                self.assertIn(ascii(first), text)
                self.assertIn(ascii(second), text)
                self.assertEqual(len(os.listdir(root)), 1)

    def test_extract_member_collision_applies_to_every_member_kind_and_to_directories(self):
        for kind, member in {
            "directory": dir_member("DIR"),
            "symlink": symlink_member("DIR", "t"),
            "hard link": link_member("DIR", "src"),
            "file": file_member("DIR", b"x"),
        }.items():
            with self.subTest(kind):
                root = self.fresh_root("kind-" + kind[:4])
                alpine.extract_member(root, file_member("src", b"s"))
                alpine.extract_member(root, dir_member("dir"))
                with self.assertRaises(alpine.ExtractionError) as caught:
                    alpine.extract_member(root, member)
                self.assertIn("collide", str(caught.exception))
                self.assertEqual(sorted(os.listdir(root)), ["dir", "src"])

    def test_extract_member_collision_in_an_ancestor_component_is_refused(self):
        self.extract(file_member("Dir/a", b"x"))
        for member in (file_member("dir/b", b"x"), dir_member("DIR/sub"), symlink_member("dIR/s", "t")):
            with self.subTest(kind=member.kind):
                with self.assertRaises(alpine.ExtractionError) as caught:
                    alpine.extract_member(self.dest, member)
                text = str(caught.exception)
                self.assertIn("collide", text)
                self.assertIn("'Dir'", text)
        self.assertEqual(self.paths(), ["Dir", "Dir/a"])

    def test_extract_member_collision_with_an_entry_that_was_already_on_disk_is_refused(self):
        write_file(os.path.join(self.dest, "Existing"), b"old")
        with self.assertRaises(alpine.ExtractionError) as caught:
            alpine.extract_member(self.dest, file_member("EXISTING", b"new"))
        self.assertIn("'Existing'", str(caught.exception))
        self.assertEqual(read_file(os.path.join(self.dest, "Existing")), b"old")

    def test_extract_member_collision_is_found_by_a_fresh_process_state(self):
        self.extract(file_member("Name", b"x"))
        alpine._ROOT_STATES.clear()
        with self.assertRaises(alpine.ExtractionError):
            alpine.extract_member(self.dest, file_member("name", b"y"))

    def test_extract_member_the_same_name_twice_is_not_a_collision(self):
        self.extract(file_member("same", b"one"), file_member("same", b"two"), dir_member("d"), dir_member("d"))
        self.assertEqual(read_file(os.path.join(self.dest, "same")), b"two")

    def test_extract_member_equal_names_in_different_directories_do_not_collide(self):
        self.extract(file_member("a/File", b"1"), file_member("b/file", b"2"), file_member("File", b"3"))
        self.assertEqual(self.paths(), ["File", "a", "a/File", "b", "b/file"])

    def test_extract_member_a_collision_writes_nothing_for_the_refused_member(self):
        self.extract(file_member("Keep", b"keep"))
        with self.assertRaises(alpine.ExtractionError):
            alpine.extract_member(self.dest, file_member("keep/child", b"x"))
        self.assertEqual(self.paths(), ["Keep"])
        self.assertEqual(read_file(os.path.join(self.dest, "Keep")), b"keep")


class ModeTests(ExtractTestCase):
    """Permission bits and read-only directories (requirements 10.10 and 16.6)."""

    def test_extract_member_read_only_directory_is_still_filled_and_ends_read_only(self):
        self.extract(dir_member("ro", 0o555))
        self.assertTrue(self.mode_of("ro") & 0o200, "a directory member is owner-writable until the final pass")
        self.extract(file_member("ro/child", b"x", 0o644), dir_member("ro/sub", 0o500))
        self.extract(file_member("ro/sub/deep", b"y"))
        self.assertTrue(self.mode_of("ro") & 0o200, "the directory stays writable while extraction runs")
        alpine.apply_directory_modes(self.dest)
        self.assertEqual(self.mode_of("ro"), 0o555)
        self.assertEqual(self.mode_of("ro/sub"), 0o500)
        self.assertEqual(read_file(os.path.join(self.dest, "ro/child")), b"x")
        self.assertEqual(read_file(os.path.join(self.dest, "ro/sub/deep")), b"y")

    def test_extract_member_second_archive_may_add_to_a_directory_the_first_left_read_only(self):
        self.extract(dir_member("var", 0o755), dir_member("var/empty", 0o555))
        alpine.apply_directory_modes(self.dest)  # the first archive is finished
        self.assertEqual(self.mode_of("var/empty"), 0o555)
        self.extract(file_member("var/empty/later", b"second archive"))  # a read-only directory
        self.extract(dir_member("var/empty/inner", 0o700), file_member("var/empty/inner/x", b"y"))
        alpine.apply_directory_modes(self.dest)
        self.assertEqual(self.mode_of("var/empty"), 0o555)
        self.assertEqual(self.mode_of("var/empty/inner"), 0o700)
        self.assertEqual(read_file(os.path.join(self.dest, "var/empty/later")), b"second archive")

    def test_extract_member_directory_left_read_only_on_disk_is_widened_and_restored(self):
        os.makedirs(os.path.join(self.dest, "ro", "inner"))
        os.chmod(os.path.join(self.dest, "ro", "inner"), 0o500)
        os.chmod(os.path.join(self.dest, "ro"), 0o555)
        self.extract(file_member("ro/inner/new", b"x"))
        alpine.apply_directory_modes(self.dest)
        self.assertEqual(self.mode_of("ro"), 0o555)
        self.assertEqual(self.mode_of("ro/inner"), 0o500)
        self.assertEqual(read_file(os.path.join(self.dest, "ro/inner/new")), b"x")

    def test_extract_member_each_directory_ends_with_the_mode_of_the_last_member_that_named_it(self):
        self.extract(dir_member("d", 0o700), dir_member("d", 0o750), dir_member("d", 0o711))
        self.extract(file_member("e/f", b"x"), dir_member("e", 0o700))  # created implicitly first
        self.extract(dir_member("g", 0o700), file_member("g/h", b"x"))
        self.extract(dir_member("i", 0o1777))
        alpine.apply_directory_modes(self.dest)
        self.assertEqual(self.mode_of("d"), 0o711)
        self.assertEqual(self.mode_of("e"), 0o700)
        self.assertEqual(self.mode_of("g"), 0o700)
        self.assertEqual(self.mode_of("i"), 0o1777)

    def test_extract_member_implicit_directories_end_with_mode_0755(self):
        self.extract(file_member("p/q/r", b"x"))
        alpine.apply_directory_modes(self.dest)
        self.assertEqual((self.mode_of("p"), self.mode_of("p/q")), (0o755, 0o755))

    def test_extract_member_directory_mode_keeps_the_low_12_bits_only(self):
        self.extract(dir_member("a", 0o40755), dir_member("b", 0o41777))
        alpine.apply_directory_modes(self.dest)
        self.assertEqual((self.mode_of("a"), self.mode_of("b")), (0o755, 0o1777))

    def test_apply_directory_modes_is_repeatable_and_does_nothing_without_a_record(self):
        alpine.apply_directory_modes(self.dest)  # nothing recorded
        self.extract(dir_member("d", 0o555))
        alpine.apply_directory_modes(self.dest)
        alpine.apply_directory_modes(self.dest)
        self.assertEqual(self.mode_of("d"), 0o555)

    def test_apply_directory_modes_leaves_a_directory_that_was_replaced_alone(self):
        self.extract(dir_member("d", 0o555), dir_member("e", 0o555))
        shutil.rmtree(os.path.join(self.dest, "d"))
        os.symlink(self.outside, os.path.join(self.dest, "d"))  # a symlink where the directory was
        os.rmdir(os.path.join(self.dest, "e"))
        write_file(os.path.join(self.dest, "e"), b"a file now", 0o640)
        alpine.apply_directory_modes(self.dest)
        self.assertTrue(os.path.islink(os.path.join(self.dest, "d")))
        self.assertEqual(self.mode_of("e"), 0o640)
        self.assert_confined()

    def test_apply_directory_modes_does_not_apply_a_record_to_a_different_directory(self):
        self.extract(dir_member("d", 0o555))
        os.rename(os.path.join(self.dest, "d"), os.path.join(self.dest, "d-old"))  # keeps the inode alive
        os.mkdir(os.path.join(self.dest, "d"), 0o711)  # another inode with the same name
        os.chmod(os.path.join(self.dest, "d"), 0o711)
        alpine.apply_directory_modes(self.dest)
        self.assertEqual(self.mode_of("d"), 0o711)

    def test_extract_member_records_are_kept_per_destination_root(self):
        other = self.fresh_root("other-root")
        self.extract(dir_member("d", 0o555))
        alpine.extract_member(other, dir_member("d", 0o500))
        alpine.apply_directory_modes(other)
        self.assertEqual(self.mode_of("d", root=other), 0o500)
        self.assertTrue(self.mode_of("d") & 0o200)  # this root has not been finished
        alpine.apply_directory_modes(self.dest)
        self.assertEqual(self.mode_of("d"), 0o555)


class OwnerTests(ExtractTestCase):
    """Owner, group and extended attributes are left alone (requirement 10.11)."""

    def test_extract_member_never_changes_owner_group_or_attributes(self):
        def forbidden(*args, **kwargs):
            raise AssertionError("owner, group or an extended attribute was changed")

        patches = [mock.patch.object(os, name, forbidden) for name in ("chown", "fchown", "lchown")]
        patches += [
            mock.patch.object(os, name, forbidden, create=True)
            for name in ("setxattr", "removexattr", "chflags", "lchflags", "lchmod")
        ]
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            self.extract(
                dir_member("d", 0o755), file_member("d/f", b"x", 0o755), symlink_member("d/l", "f"),
                link_member("d/h", "d/f"), dir_member("e", 0o555),
            )
            alpine.apply_directory_modes(self.dest)
        info = os.lstat(os.path.join(self.dest, "d/f"))
        self.assertEqual((info.st_uid, info.st_gid), (os.getuid(), os.stat(self.dest).st_gid))

    def test_extract_member_source_holds_no_call_that_changes_owner_or_attributes(self):
        source = read_file(os.path.join(_HERE, "alpine.py")).decode("utf-8")
        start = source.index("def extract_member(")
        for word in ("chown", "xattr", "chflags", "setfsuid", "lchmod"):
            self.assertNotIn(word, source[start:], word)


def tar_of(entries, end_blocks=True):
    """A tar from tuples (name, data, kind, linkname) or ready bytes; GNU format."""
    blocks = []
    for entry in entries:
        if isinstance(entry, bytes):
            blocks.append(entry)
            continue
        name, data, kind, linkname = entry
        info = tarfile.TarInfo(name)
        info.type = kind
        info.mode = 0o755 if kind == tarfile.DIRTYPE else 0o644
        info.linkname = linkname
        regular = kind in (tarfile.REGTYPE, tarfile.AREGTYPE)
        info.size = len(data) if regular else 0
        header = info.tobuf(tarfile.GNU_FORMAT, "utf-8", "surrogateescape")
        blocks.append(header + (data + b"\0" * (-len(data) % 512) if regular else b""))
    return b"".join(blocks) + (b"\0" * 1024 if end_blocks else b"")


class MembersFromTarTests(ExtractTestCase):
    """members_from_tar turns each TarInfo into a Member without extract or extractall."""

    def setUp(self):
        super().setUp()
        for method in ("extract", "extractall"):
            self.patch_object(
                tarfile.TarFile, method,
                side_effect=AssertionError(f"TarFile.{method} must not be used"),
            )

    def test_members_from_tar_converts_each_type(self):
        data = b"file bytes " * 100
        tar = tar_of([
            ("dir/", b"", tarfile.DIRTYPE, ""),
            ("dir/file", data, tarfile.REGTYPE, ""),
            ("dir/old-style", b"x", tarfile.AREGTYPE, ""),
            ("dir/sym", b"", tarfile.SYMTYPE, "/bin/busybox"),
            ("dir/dangling", b"", tarfile.SYMTYPE, "../nowhere"),
            ("dir/hard", b"", tarfile.LNKTYPE, "dir/file"),
            ("empty", b"", tarfile.REGTYPE, ""),
        ])
        members = alpine.members_from_tar(tar)
        self.assertEqual(
            [(m.name, m.kind) for m in members],
            [("dir", "dir"), ("dir/file", "file"), ("dir/old-style", "file"), ("dir/sym", "symlink"),
             ("dir/dangling", "symlink"), ("dir/hard", "link"), ("empty", "file")],
        )
        by_name = {m.name: m for m in members}
        self.assertEqual(by_name["dir/file"].size, len(data))
        self.assertEqual(by_name["dir/file"].reader(), data)
        self.assertEqual(by_name["empty"].size, 0)
        self.assertEqual(by_name["empty"].reader(), b"")
        self.assertEqual(by_name["dir/sym"].linkname, "/bin/busybox")
        self.assertEqual(by_name["dir/hard"].linkname, "dir/file")
        self.assertEqual(by_name["dir"].mode, 0o755)
        self.assertEqual(by_name["dir/file"].mode, 0o644)
        self.assertTrue(all(isinstance(m, alpine.Member) for m in members))

    def test_members_from_tar_members_extract_to_the_same_tree(self):
        tar = tar_of([
            ("usr/", b"", tarfile.DIRTYPE, ""),
            ("usr/bin/tool", b"tool", tarfile.REGTYPE, ""),
            ("usr/bin/alias", b"", tarfile.SYMTYPE, "tool"),
            ("usr/bin/copy", b"", tarfile.LNKTYPE, "usr/bin/tool"),
        ])
        for member in alpine.members_from_tar(tar):
            alpine.extract_member(self.dest, member)
        alpine.apply_directory_modes(self.dest)
        self.assertEqual(read_file(os.path.join(self.dest, "usr/bin/copy")), b"tool")
        self.assertEqual(os.readlink(os.path.join(self.dest, "usr/bin/alias")), "tool")

    def test_members_from_tar_mode_keeps_the_low_12_bits(self):
        info = tarfile.TarInfo("f")
        info.mode = 0o104755
        info.size = 1
        tar = info.tobuf(tarfile.GNU_FORMAT, "utf-8", "surrogateescape") + b"x" + b"\0" * 511 + b"\0" * 1024
        (member,) = alpine.members_from_tar(tar)
        self.assertEqual(member.mode, 0o4755)

    def test_members_from_tar_device_fifo_and_other_types_are_refused_before_anything_is_extracted(self):
        for label, kind in [
            ("character device", tarfile.CHRTYPE), ("block device", tarfile.BLKTYPE),
            ("FIFO", tarfile.FIFOTYPE), ("contiguous file", tarfile.CONTTYPE),
        ]:
            with self.subTest(label):
                tar = tar_of([("before", b"x", tarfile.REGTYPE, ""), ("node\x1b", b"", kind, ""), ("after", b"y", tarfile.REGTYPE, "")])
                with self.assertRaises(alpine.ExtractionError) as caught:
                    alpine.members_from_tar(tar)
                text = str(caught.exception)
                self.assertIn(label, text)
                self.assertIn("'node\\x1b'", text)
                self.assert_text_is_escaped(text)
        self.assertEqual(self.tree(), [])

    def test_members_from_tar_unknown_type_flag_is_refused(self):
        tar = tar_of([("odd", b"", b"Z", "")])
        with self.assertRaises(alpine.ExtractionError) as caught:
            alpine.members_from_tar(tar)
        self.assertIn("type", str(caught.exception))
        self.assertIn("only files, directories, symlinks and hard links", str(caught.exception))

    def test_members_from_tar_zero_bytes_is_an_empty_archive_and_an_end_marker_is_optional(self):
        self.assertEqual(alpine.members_from_tar(b""), [])
        cut = tar_of([("f", b"x", tarfile.REGTYPE, "")], end_blocks=False)
        self.assertEqual([m.name for m in alpine.members_from_tar(cut)], ["f"])
        self.assertEqual([m.name for m in alpine.members_from_tar(bytearray(cut))], ["f"])
        self.assertEqual([m.name for m in alpine.members_from_tar(memoryview(cut))], ["f"])

    def test_members_from_tar_unreadable_tar_is_refused(self):
        for label, data in {
            "text": b"this is not a tar archive at all" * 40,
            "gzip": gzip.compress(tar_of([("f", b"x", tarfile.REGTYPE, "")])),
            "one block of noise": bytes(range(256)) * 2,
        }.items():
            with self.subTest(label):
                with self.assertRaises(alpine.ExtractionError) as caught:
                    alpine.members_from_tar(data)
                self.assertIn("not a readable tar archive", str(caught.exception))

    def test_members_from_tar_cut_data_is_refused_at_conversion_or_at_extraction(self):
        tar = tar_of([("f", b"0123456789" * 100, tarfile.REGTYPE, "")], end_blocks=False)
        cut = tar[: 512 + 300]
        try:
            members = alpine.members_from_tar(cut)
        except alpine.ExtractionError:
            return  # refused at conversion
        with self.assertRaises(alpine.ExtractionError) as caught:
            alpine.extract_member(self.dest, members[0])
        self.assertIn("declares 1000", str(caught.exception))
        self.assertEqual(self.tree(), [])

    def test_members_from_tar_bad_input_type_is_a_type_error(self):
        for bad in ("text", None, 5, ["x"]):
            with self.subTest(bad=repr(bad)), self.assertRaises(TypeError):
                alpine.members_from_tar(bad)

    def test_members_from_tar_names_are_returned_as_the_archive_spells_them(self):
        tar = tar_of([("./a/", b"", tarfile.DIRTYPE, ""), ("../up", b"x", tarfile.REGTYPE, ""), ("/abs", b"x", tarfile.REGTYPE, "")])
        members = alpine.members_from_tar(tar)
        self.assertEqual([m.name for m in members][1:], ["../up", "/abs"])
        for member in members[1:]:
            self.refuse(member)  # extract_member, not the converter, checks names
        self.assertEqual(self.paths(), [])

    def test_members_from_tar_long_names_use_the_gnu_extension(self):
        name = "/".join(["d" * 100] * 3) + "/leaf"
        (member,) = alpine.members_from_tar(tar_of([(name, b"x", tarfile.REGTYPE, "")]))
        self.assertEqual(member.name, name)

    def test_members_from_tar_the_converter_runs_without_a_process_or_a_file(self):
        alpine.members_from_tar(tar_of([("f", b"x", tarfile.REGTYPE, "")]))
        self.assertEqual(self.tree(), [])


def _load_script(file_name, module_name):
    """Load a hyphenated script from the directory of this file (design decision DD-2)."""
    spec = importlib.util.spec_from_file_location(module_name, os.path.join(_HERE, file_name))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PROPERTY_COMPONENTS = ("a", "b", "..", ".", "", "link")
PROPERTY_SYMLINK_TARGETS = ("/outside", "../outside", "a", "link")
PROPERTY_INITIAL_SYMLINKS = (None, None, None, ("link", "../outside"), ("link", "/outside"), ("a", "../outside"),
                             ("b", "/outside"), ("link", "a"))
KERNEL_PREFIX = "lib/modules/"


def through_a_symlink(root, name):
    """True when writing the member `name` would pass through an existing symlink below `root`.

    Names with an empty, `.` or `..` component are left out: they are refused for other reasons.
    """
    while name.startswith("./"):
        name = name[2:]
    name = name.rstrip("/")
    parts = name.split("/")
    if not name or any(part in ("", ".", "..") for part in parts):
        return False
    current = root
    for part in parts[:-1]:
        current = os.path.join(current, part)
        info = lstat_or_none(current)
        if info is None or not stat.S_ISDIR(info.st_mode):
            return stat.S_ISLNK(info.st_mode) if info is not None else False
    return False


class ExtractionConfinementPropertyTests(HermeticTestCase):
    """Property 9: the three call sites of the extractor never write outside the root or through a symlink."""

    SEED = 0x5E7C09
    CASES = 500
    MINIMUM_ATTACKS = 25

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.kernel = _load_script("fetch-kernel.py", "fetch_kernel_for_confinement")
        cls.rootfs = _load_script("build-rootfs.py", "build_rootfs_for_confinement")

    def setUp(self):
        super().setUp()
        self.forbid_processes()
        self.counter = 0
        self.attacks = 0

    # -- cases ---------------------------------------------------------------

    @staticmethod
    def _case(rng):
        members = []
        for index in range(rng.randint(1, 12)):
            name = "/".join(rng.choice(PROPERTY_COMPONENTS) for _ in range(rng.choice((1, 1, 2, 2, 3))))
            kind = rng.choice(("file", "dir", "symlink", "link"))
            files = [entry[0] for entry in members if entry[1] == "file"]
            if kind == "symlink":
                target = rng.choice(PROPERTY_SYMLINK_TARGETS)
            elif kind == "link":
                target = rng.choice(files or ["a", "b", "link"])
            else:
                target = ""
            members.append((name, kind, target, bytes([97 + index]) * (index % 4)))
        return {"members": members, "initial": rng.choice(PROPERTY_INITIAL_SYMLINKS), "hosts": rng.random() < 0.8}

    def _fresh(self, label):
        """A new case directory holding `dest`, `outside` with a sentinel, and the snapshot to compare with."""
        self.counter += 1
        case_dir = os.path.join(self.tmp, "%s-%d" % (label, self.counter))
        os.mkdir(case_dir)
        root = os.path.join(case_dir, "dest")
        outside = os.path.join(case_dir, "outside")
        os.mkdir(root)
        os.mkdir(outside)
        write_file(os.path.join(outside, "sentinel"), SENTINEL_BYTES, 0o644)
        return case_dir, root, outside, snapshot_tree(outside)

    def _assert_confined(self, case_dir, outside, before):
        self.assertEqual(read_file(os.path.join(outside, "sentinel")), SENTINEL_BYTES)
        self.assertEqual(snapshot_tree(outside), before)
        self.assertEqual(sorted(os.listdir(case_dir)), sorted({"dest", "outside"} | self._extra_names))
        self.assertFalse(os.path.lexists("/outside"))

    _extra_names = frozenset()

    @staticmethod
    def _plant(root, initial, prefix):
        if prefix:
            os.makedirs(os.path.join(root, prefix))
        if initial is not None:
            name, target = initial
            if prefix and target.startswith("../"):
                target = "../" * prefix.count("/") + target  # still leads to the sentinel directory
            os.symlink(target, os.path.join(root, prefix, name))

    @staticmethod
    def _finish(root):
        try:
            alpine.apply_directory_modes(root)
        except (alpine.ExtractionError, OSError):
            pass

    # -- site 1: alpine.extract_member ---------------------------------------

    @staticmethod
    def _member(entry, prefix=""):
        name, kind, target, data = entry
        if kind == "file":
            return file_member(prefix + name, data)
        if kind == "dir":
            return dir_member(prefix + name)
        if kind == "symlink":
            return symlink_member(prefix + name, target)
        return link_member(prefix + name, prefix + target)

    def _check_direct(self, case):
        case_dir, root, outside, before = self._fresh("direct")
        self._plant(root, case["initial"], "")
        members = [self._member(entry) for entry in case["members"]]
        try:
            for member in members:
                blocked = through_a_symlink(root, member.name)
                try:
                    alpine.extract_member(root, member)
                except alpine.ExtractionError:
                    continue
                if blocked:
                    self.fail("member %r was written through a symlink" % member.name)
        finally:
            self._finish(root)
        self._assert_confined(case_dir, outside, before)
        # The same sequence without protection: how often does it really reach the outside directory?
        naive_dir, naive_root, naive_outside, naive_before = self._fresh("naive")
        self._plant(naive_root, case["initial"], "")
        naive_extract(naive_root, members)
        if snapshot_tree(naive_outside) != naive_before:
            self.attacks += 1

    # -- site 2: a tar converted by members_from_tar --------------------------

    @staticmethod
    def _tar_entry(entry, prefix):
        name, kind, target, data = entry
        if kind == "file":
            return (prefix + name, data, tarfile.REGTYPE, "")
        if kind == "dir":
            return (prefix + name, b"", tarfile.DIRTYPE, "")
        if kind == "symlink":
            return (prefix + name, b"", tarfile.SYMTYPE, target)
        return (prefix + name, b"", tarfile.LNKTYPE, prefix + target)

    def _check_tar(self, case, label, prefix, extract, visible):
        case_dir, root, outside, before = self._fresh(label)
        self._plant(root, case["initial"], prefix.rstrip("/"))
        tars = [tar_of([self._tar_entry(entry, prefix)]) for entry in case["members"]]
        try:
            for entry, single in zip(case["members"], tars):
                full_name = prefix + entry[0]
                blocked = visible(full_name) and through_a_symlink(root, full_name)
                try:
                    extract(root, single)
                except alpine.ExtractionError:
                    continue
                if blocked:
                    self.fail("member %r was written through a symlink" % full_name)
        finally:
            self._finish(root)
        self._assert_confined(case_dir, outside, before)
        # The whole sequence in one tar stops at its first refusal and must stay inside the root as well.
        whole_dir, whole_root, whole_outside, whole_before = self._fresh(label + "-whole")
        self._plant(whole_root, case["initial"], prefix.rstrip("/"))
        try:
            extract(whole_root, tar_of([self._tar_entry(entry, prefix) for entry in case["members"]]))
        except alpine.ExtractionError:
            pass
        finally:
            self._finish(whole_root)
        self._assert_confined(whole_dir, whole_outside, whole_before)

    # -- site 3: the overlay copy of build-rootfs.py ------------------------------

    def _check_overlay(self, case):
        if not case["hosts"]:
            return False
        case_dir, root, outside, before = self._fresh("overlay")
        source = os.path.join(case_dir, "src")
        os.mkdir(source)
        self._extra_names = frozenset({"src"})
        try:
            made_links = False
            outside_links = False
            for name, kind, target, data in case["members"]:
                parts = name.split("/")
                if any(part in ("", ".", "..") for part in parts) or through_a_symlink(source, name):
                    continue  # a host tree cannot hold this member
                path = os.path.join(source, name)
                try:
                    if kind == "dir":
                        os.makedirs(path, exist_ok=True)
                    elif kind == "file":
                        os.makedirs(os.path.dirname(path), exist_ok=True)
                        write_file(path, data, 0o644)
                    elif kind == "symlink":
                        os.makedirs(os.path.dirname(path), exist_ok=True)
                        os.symlink(target, path)
                        # "../outside" leaves the source only from its top level (below b/ it is source/outside).
                        outside_links = outside_links or target == "/outside" or (target == "../outside" and len(parts) == 1)
                    else:
                        os.makedirs(os.path.dirname(path), exist_ok=True)
                        os.link(os.path.join(source, target), path)
                except OSError:
                    continue  # the host refuses it too (a file where a directory is needed, an existing name, ...)
            initial = case["initial"]
            planted_outside = False
            if initial is not None and initial[1] in ("/outside", "../outside"):
                os.symlink(initial[1], os.path.join(root, "opt"))  # the guest destination passes through it
                planted_outside = True
            expected_refusal = outside_links or planted_outside
            try:
                self.rootfs.copy_overlay(source, root, "/opt/x")
            except (alpine.ExtractionError, self.rootfs.AssemblyError):
                self.assertTrue(expected_refusal, "a representable source was refused")
            else:
                self.assertFalse(expected_refusal, "a symlink that leaves the source or the root was copied")
            self._finish(root)
            self._assert_confined(case_dir, outside, before)
            self.assertFalse(os.path.lexists(os.path.join(outside, "x")))
        finally:
            self._extra_names = frozenset()
        return True

    # -- the property -------------------------------------------------------

    def _check(self, case):
        self._check_direct(case)
        self._check_tar(case, "kernel", KERNEL_PREFIX, self.kernel.extract_wanted, self.kernel.wanted_member)
        self._check_tar(
            case, "rootfs", "", lambda root, tar: self.rootfs.extract_archive(tar, root),
            lambda name: not self.rootfs.first_component_is_hidden(name),
        )
        self.overlays += self._check_overlay(case)

    def test_member_extraction_confinement_property(self):
        self.overlays = 0
        self._for_all(self.SEED, self.CASES, self._case, self._check)
        self.assertGreaterEqual(self.attacks, self.MINIMUM_ATTACKS, "too few sequences reach the outside directory")
        self.assertGreaterEqual(self.overlays, 100, "too few sequences are representable as a host tree")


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

    def test_security_rules_register_covers_the_required_criteria(self):
        covered = {entry["criteria"] for entry in SECURITY_RULES}
        self.assertTrue({"10.1", "10.3", "10.5", "10.8", "10.9", "10.12"} <= covered, covered)


# ===========================================================================
# 4. SECURITY_RULES (the Security_Rule_Register of this module)
# ===========================================================================
#
# One entry per mutation, in the format of test_alpine.py: "file" is relative to
# the repository root, "old" occurs exactly once in that file, and "tests" are
# bare test-method names, each unique in this module and not contained in another
# method name; at least one must fail on the mutated copy.

SECURITY_RULES = [
    # Requirement 10 criterion 1: names are checked before anything is touched.
    {
        "criteria": "10.1",
        "rule": "a `..` component is refused",
        "tests": ["test_extract_member_bad_name_is_refused_for_every_member_kind_and_writes_nothing"],
        "file": "image/alpine.py",
        "old": 'if part in (".", ".."):',
        "new": "if False:",
    },
    {
        "criteria": "10.1",
        "rule": "an absolute name is refused",
        "tests": ["test_extract_member_bad_name_is_refused_for_every_member_kind_and_writes_nothing"],
        "file": "image/alpine.py",
        "old": 'if text.startswith("/"):',
        "new": "if False:",
    },
    {
        "criteria": "10.1",
        "rule": "a NUL byte in a name is refused",
        "tests": ["test_extract_member_bad_name_is_refused_for_every_member_kind_and_writes_nothing"],
        "file": "image/alpine.py",
        "old": 'if "\\x00" in name:',
        "new": "if False:",
    },
    {
        "criteria": "10.1",
        "rule": "a component over 255 bytes is refused",
        "tests": [
            "test_extract_member_name_of_255_bytes_is_accepted_and_256_is_not",
            "test_extract_member_bad_name_is_refused_for_every_member_kind_and_writes_nothing",
        ],
        "file": "image/alpine.py",
        "old": "if length > NAME_MAX_BYTES:",
        "new": "if False:",
    },
    {
        "criteria": "10.1",
        "rule": "an empty or `.` name is skipped, not extracted",
        "tests": ["test_extract_member_empty_and_dot_names_are_skipped"],
        "file": "image/alpine.py",
        "old": 'if text in ("", "."):',
        "new": "if False:",
    },
    # Requirement 10 criterion 3: no member is written through a symlink.
    {
        "criteria": "10.3",
        "rule": "the walk below the root never follows a symlink",
        "tests": [
            "test_extract_member_member_below_a_symlink_to_outside_is_refused",
            "test_extract_member_symlink_that_exists_before_the_extraction_is_refused",
            "test_extract_member_hard_link_to_a_file_below_a_symlink_is_refused",
            "test_member_extraction_confinement_property",
        ],
        "file": "image/alpine.py",
        "old": "    fresh = False  # True once a directory was created here: everything below it is empty\n",
        "new": (
            "    fresh = False\n"
            "    if parts:\n"
            "        for _i in range(len(parts)):\n"
            "            try:\n"
            '                os.mkdir("/".join(parts[: _i + 1]), 0o755, dir_fd=root_fd)\n'
            "            except FileExistsError:\n"
            "                pass\n"
            '        return os.open("/".join(parts), os.O_RDONLY | os.O_DIRECTORY, dir_fd=root_fd)\n'
        ),
    },
    {
        "criteria": "10.3",
        "rule": "the destination root must not be a symlink",
        "tests": ["test_extract_member_root_that_is_a_symlink_is_refused"],
        "file": "image/alpine.py",
        "old": (
            "    if stat.S_ISLNK(info.st_mode):\n"
            '        raise ExtractionError(f"destination root {shown} is a symlink")'
        ),
        "new": (
            "    if False:\n"
            '        raise ExtractionError(f"destination root {shown} is a symlink")'
        ),
    },
    # Requirement 10 criteria 5 and 6: regular files.
    {
        "criteria": "10.5",
        "rule": "a file is created exclusively and without following a symlink",
        "tests": ["test_extract_member_leaf_is_created_exclusively_and_never_through_a_symlink"],
        "file": "image/alpine.py",
        "old": (
            "        name,\n"
            "        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,\n"
            "        0o600,\n"
            "        dir_fd=parent_fd,"
        ),
        "new": (
            "        name,\n"
            "        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,\n"
            "        0o600,\n"
            "        dir_fd=parent_fd,"
        ),
    },
    {
        "criteria": "10.5",
        "rule": "an existing symlink at the destination is removed, not followed",
        "tests": ["test_extract_member_leaf_symlink_to_an_outside_file_is_replaced_without_writing_through"],
        "file": "image/alpine.py",
        "old": "os.unlink(name, dir_fd=parent_fd)  # a symlink is unlinked, not followed",
        "new": "pass",
    },
    {
        "criteria": "10.5",
        "rule": "an existing directory at the destination of a file is refused and kept",
        "tests": ["test_extract_member_existing_directory_at_the_destination_is_refused_and_kept"],
        "file": "image/alpine.py",
        "old": "if info is not None:\n                if stat.S_ISDIR(info.st_mode):",
        "new": "if info is not None:\n                if False:",
    },
    {
        "criteria": "10.6",
        "rule": "a file member that yields another number of bytes than declared is refused",
        "tests": ["test_extract_member_short_data_is_refused_and_leaves_no_partial_file"],
        "file": "image/alpine.py",
        "old": "if len(data) != size:",
        "new": "if False:",
    },
    # Requirement 10 criterion 8: symlink members.
    {
        "criteria": "10.8",
        "rule": "the target text of a symlink member is kept unchanged",
        "tests": ["test_extract_member_symlink_target_text_is_kept_unchanged"],
        "file": "image/alpine.py",
        "old": "os.symlink(target, name, dir_fd=parent_fd)",
        "new": 'os.symlink(target.lstrip("/"), name, dir_fd=parent_fd)',
    },
    {
        "criteria": "10.8",
        "rule": "an empty symlink target is refused",
        "tests": ["test_extract_member_empty_or_nul_symlink_target_is_refused"],
        "file": "image/alpine.py",
        "old": 'if not isinstance(target, str) or target == "":',
        "new": "if False:",
    },
    {
        "criteria": "10.8",
        "rule": "a symlink target with a NUL byte is refused",
        "tests": ["test_extract_member_empty_or_nul_symlink_target_is_refused"],
        "file": "image/alpine.py",
        "old": 'if "\\x00" in target:',
        "new": "if False:",
    },
    # Requirement 10 criterion 9: hard links are independent copies of regular files.
    {
        "criteria": "10.9",
        "rule": "the result of a hard link member has a link count of 1",
        "tests": [
            "test_extract_member_hard_link_is_an_independent_copy_with_the_members_mode",
            "test_extract_member_valid_sequence_is_written_with_bytes_modes_and_targets",
        ],
        "file": "image/alpine.py",
        "old": "_write_file(parent_fd, name, data, mode)\n",
        "new": (
            "_write_file(parent_fd, name, data, mode)\n"
            '                os.link(name, name + "~", src_dir_fd=parent_fd, dst_dir_fd=parent_fd)\n'
        ),
    },
    {
        "criteria": "10.9",
        "rule": "the source of a hard link must be a regular file",
        "tests": ["test_extract_member_hard_link_to_a_directory_is_refused"],
        "file": "image/alpine.py",
        "old": (
            "        if not stat.S_ISREG(info.st_mode):\n"
            "            raise ExtractionError(\n"
            '                f"{shown}: hard link source {source} is not a regular file"'
        ),
        "new": (
            "        if False:\n"
            "            raise ExtractionError(\n"
            '                f"{shown}: hard link source {source} is not a regular file"'
        ),
    },
    {
        "criteria": "10.9",
        "rule": "the source of a hard link must exist",
        "tests": ["test_extract_member_hard_link_to_an_absent_file_is_refused_and_creates_nothing"],
        "file": "image/alpine.py",
        "old": "        if info is None:\n            raise ExtractionError(f\"{shown}: hard link source {source} does not exist\")",
        "new": "        if False:\n            raise ExtractionError(f\"{shown}: hard link source {source} does not exist\")",
    },
    # Requirement 10 criterion 10: read-only directories do not block extraction.
    {
        "criteria": "10.10",
        "rule": "a directory stays owner-writable while members are written below it",
        "tests": ["test_extract_member_read_only_directory_is_still_filled_and_ends_read_only"],
        "file": "image/alpine.py",
        "old": "os.fchmod(fd, mode | _OWNER_RWX)",
        "new": "os.fchmod(fd, mode)",
    },
    {
        "criteria": "10.10",
        "rule": "a directory that an earlier archive left read-only is widened before it is entered",
        "tests": ["test_extract_member_second_archive_may_add_to_a_directory_the_first_left_read_only"],
        "file": "image/alpine.py",
        "old": "_chmod_dir(parent_fd, name, perm | _OWNER_RWX)",
        "new": "_chmod_dir(parent_fd, name, perm)",
    },
    {
        "criteria": "10.10",
        "rule": "the recorded directory modes are applied after the last member",
        "tests": ["test_extract_member_read_only_directory_is_still_filled_and_ends_read_only"],
        "file": "image/alpine.py",
        "old": "if (opened.st_dev, opened.st_ino) == (device, inode):",
        "new": "if False:",
    },
    # Requirement 10 criterion 12: Collisions.
    {
        "criteria": "10.12",
        "rule": "two different names that fold to one key in a directory are refused",
        "tests": [
            "test_extract_member_names_that_differ_only_by_case_collide",
            "test_extract_member_collision_applies_to_every_member_kind_and_to_directories",
        ],
        "file": "image/alpine.py",
        "old": "if other != name and _fold_name(other) == key:",
        "new": "if False:",
    },
    {
        "criteria": "10.12",
        "rule": "the folding key includes Unicode normalization",
        "tests": ["test_extract_member_names_that_differ_only_by_unicode_normalization_collide"],
        "file": "image/alpine.py",
        "old": 'return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())',
        "new": "return name.casefold()",
    },
]


if __name__ == "__main__":
    unittest.main()
