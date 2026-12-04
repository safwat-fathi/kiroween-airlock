"""Offline tests for image/build-rootfs.py (guest-image spec, tasks 11.2, 11.3, 11.5, 11.6, 11.10, 11.11 and 11.12).

The file has these sections:

  1. Harness, copied from image/test_alpine.py and never imported (design
     decision DD-5). build-rootfs.py has a hyphen in its name, so it is loaded
     with importlib (DD-2).
  2. Builders: tar members, synthetic Apk_Files and index records, a synthetic
     minirootfs, and a fake mirror (`alpine.download` and `alpine.load_index`
     are replaced) plus a fake mke2fs runner.
  3. Tests: options, the minirootfs check and its tamper property, the
     resolver and its permutation property, tree assembly and its idempotence
     property, the overlay copy, image creation, and the check of the register.
  4. SECURITY_RULES, the Security_Rule_Register of this module.

No test makes a network access, starts curl, openssl or the real mke2fs. The
packages still go through the real alpine.fetch_verified() and
alpine.verify_apk().
"""

import ast
import base64
import contextlib
import dataclasses
import gzip
import hashlib
import importlib.util
import inspect
import io
import json
import os
import random
import re
import shutil
import signal
import socket
import stat
import string
import struct
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import types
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
# 2. Builders
# ===========================================================================

SCRIPT_PATH = os.path.join(_HERE, "build-rootfs.py")


def load_script(name, path):
    """Load a script whose file name is not a Python identifier (design decision DD-2)."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BR = load_script("build_rootfs_under_test", SCRIPT_PATH)

GIB = 1073741824
MARKER = "marker-7c41e9"  # in synthetic file content; must never appear in an error message
DEFAULT_NAMES = (
    "alpine-baselayout", "busybox", "musl", "ca-certificates-bundle", "nodejs",
    "npm", "python3", "py3-pip", "composer", "git",
)


def tar_entry(name, data=b"", kind=tarfile.REGTYPE, linkname="", mode=None):
    """One tar member (GNU format, so names over 100 bytes work) as bytes."""
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = (0o755 if kind == tarfile.DIRTYPE else 0o644) if mode is None else mode
    info.mtime = 0
    info.linkname = linkname
    regular = kind in (tarfile.REGTYPE, tarfile.AREGTYPE)
    info.size = len(data) if regular else 0
    header = info.tobuf(tarfile.GNU_FORMAT, "utf-8", "surrogateescape")
    return header + (data + b"\0" * (-len(data) % 512) if regular else b"")


def make_tar(entries, end_blocks=True):
    """A tar from entries: bytes, or argument tuples for tar_entry()."""
    blocks = [entry if isinstance(entry, bytes) else tar_entry(*entry) for entry in entries]
    return b"".join(blocks) + (b"\0" * 1024 if end_blocks else b"")


def read_image(path):
    """The first 4096 bytes of an image file (the images are sparse files of gigabytes)."""
    with open(path, "rb") as handle:
        return handle.read(4096)


def gz(data):
    return gzip.compress(data, mtime=0)


def d(name, mode=0o755):
    """A directory entry."""
    return (name + "/", b"", tarfile.DIRTYPE, "", mode)


def f(name, data=b"", mode=0o644):
    """A regular file entry."""
    return (name, data, tarfile.REGTYPE, "", mode)


def s(name, target):
    """A symlink entry."""
    return (name, b"", tarfile.SYMTYPE, target, 0o777)


def control_checksum(control_stream):
    return "Q1" + base64.b64encode(hashlib.sha1(control_stream).digest()).decode("ascii")


def make_apk(name, version, data_tar):
    """A synthetic Apk_File whose data stream is `data_tar`, and its Index_Record (D and p are added by the caller)."""
    data_stream = gz(data_tar)
    pkginfo = (
        f"pkgname = {name}\npkgver = {version}\ndatahash = {hashlib.sha256(data_stream).hexdigest()}\n"
    ).encode("ascii")
    control_stream = gz(make_tar([(".PKGINFO", pkginfo)], end_blocks=False))
    signature_stream = gz(make_tar([(".SIGN.RSA.synthetic.rsa.pub", b"\x01" * 256)], end_blocks=False))
    record = alpine.IndexRecord(
        P=name, V=version, A="aarch64", C=control_checksum(control_stream), S=len(data_stream)
    )
    return signature_stream + control_stream + data_stream, record


def rec(name, deps=(), provides=(), k=0, version="1.0-r0"):
    """An Index_Record with no package behind it (resolver tests)."""
    return alpine.IndexRecord(
        P=name, V=version, A="aarch64", C=control_checksum(name.encode()), D=tuple(deps), p=tuple(provides), k=k
    )


PINS_BRANCH = "v3.99"
MINIROOTFS_NAME = "alpine-minirootfs-3.99.7-aarch64.tar.gz"


def pins_text(minirootfs_gz):
    return (
        f"ALPINE_BRANCH={PINS_BRANCH}\n"
        f"MINIROOTFS={MINIROOTFS_NAME}\n"
        f"MINIROOTFS_SHA256={hashlib.sha256(minirootfs_gz).hexdigest()}\n"
        "PNPM_VERSION=9.8.7\n"
        "PNPM_SHA256=" + hashlib.sha256(b"synthetic pnpm").hexdigest() + "\n"
    )


def base_minirootfs_entries():
    """What a real minirootfs holds, in small: the standard directories and a few files."""
    return [
        d("bin"), f("bin/busybox", b"mini busybox", 0o755), s("bin/sh", "busybox"),
        d("dev"), d("etc"), f("etc/os-release", b"NAME=synthetic\n"), f("etc/shared", b"minirootfs"),
        d("proc"), d("root", 0o700), d("sys"), d("tmp", 0o1777), d("usr"), d("usr/bin"),
        d("var"), d("var/empty", 0o555),
    ]


def default_package_entries():
    """(name, tar entries, dependency tokens, provided tokens) of the ten default packages and a php."""
    return {
        "alpine-baselayout": ([d("etc"), f("etc/alpine-release", b"3.99.7\n"), f("etc/profile", b"# profile\n")], (), ()),
        "busybox": ([d("bin"), f("bin/busybox", b"busybox binary", 0o755), f("etc/shared", b"busybox")], ("so:libc.musl-aarch64.so.1",), ()),
        "musl": ([d("lib"), f("lib/ld-musl-aarch64.so.1", b"musl", 0o755), f("etc/shared", b"musl")], (), ("so:libc.musl-aarch64.so.1=1",)),
        "ca-certificates-bundle": ([d("etc/ssl/certs"), f("etc/ssl/certs/ca-certificates.crt", b"certs")], (), ()),
        "nodejs": ([d("usr/bin"), f("usr/bin/node", b"node", 0o755)], ("musl",), ("cmd:node=20",)),
        "npm": ([d("usr/bin"), s("usr/bin/npm", "../lib/node_modules/npm/bin/npm-cli.js")], ("nodejs",), ("cmd:npm",)),
        "python3": ([d("usr/bin"), f("usr/bin/python3", b"python", 0o755)], ("musl",), ("cmd:python3",)),
        "py3-pip": ([d("usr/bin"), f("usr/bin/pip", b"pip", 0o755)], ("python3",), ("cmd:pip",)),
        "composer": ([d("usr/bin"), f("usr/bin/composer", b"composer", 0o755)], ("cmd:php",), ()),
        "php84": ([d("usr/bin"), f("usr/bin/php", b"php", 0o755)], ("musl", "!php83"), ("cmd:php=8.4",)),
        "git": ([d("usr/bin"), f("usr/bin/git", b"git", 0o755), f("etc/shared", b"git")], ("musl", "so:libz.so.1"), ()),
        "zlib": ([d("lib"), f("lib/libz.so.1", b"zlib")], (), ("so:libz.so.1=1.3",)),
    }


class RootfsTestCase(HermeticTestCase):
    """Base class: a fake mirror, a fake mke2fs and the options of a normal run.

    Attributes after setUp: cache (Cache_Dir, not created yet), out (the image
    path, its parent exists), pins (a PINS file, written by build_mirror),
    mini_entries and packages (what the mirror will serve; change them before
    run_script), repo_of (package -> repository), served, indexes, downloads,
    index_calls, and mke2fs_calls with mke2fs_status and mke2fs_stderr.
    """

    def setUp(self):
        super().setUp()
        self.forbid_processes()  # the packages' scripts must not run, and mke2fs is faked
        self.cache = self.path("cache")
        self.make_dir("out")
        self.out = self.path("out", "rootfs.img")
        self.pins = self.path("PINS")
        self.mini_entries = base_minirootfs_entries()
        self.packages = default_package_entries()
        self.repo_of = {"composer": "community", "php84": "community"}
        self.built = False
        self.downloads = []
        self.index_calls = []
        self.mke2fs_calls = []
        self.mke2fs_status = 0
        self.mke2fs_stderr = b""
        fake_tool = write_file(self.path("bin", "mke2fs"), b"#!/bin/sh\n", 0o755)
        self.patch_object(BR, "MKE2FS", fake_tool)
        self.real_run_mke2fs = BR.run_mke2fs
        self.patch_object(BR, "run_mke2fs", self._run_mke2fs)
        self.patch_object(alpine, "download", self._download)
        self.patch_object(alpine, "load_index", self._load_index)

    # -- the fake mirror -------------------------------------------------------

    def build_mirror(self):
        self.minirootfs = gz(make_tar(self.mini_entries, end_blocks=False))
        self.served = {(None, MINIROOTFS_NAME): self.minirootfs}
        self.indexes = {"main": [], "community": []}
        for name, (entries, deps, provides) in self.packages.items():
            hidden = [
                f(".PKGINFO", f"pkgname = {name}\n".encode()),
                f(".post-install", b"#!/bin/sh\ntouch /tmp/" + MARKER.encode() + b"\n", 0o755),
                f(".SIGN.RSA.synthetic.rsa.pub", b"signature"),
            ]
            apk, record = make_apk(name, "1.0-r0", make_tar(hidden + list(entries), end_blocks=False))
            record = dataclasses.replace(record, D=tuple(deps), p=tuple(provides))
            repository = self.repo_of.get(name, "main")
            self.served[(repository, f"{name}-1.0-r0.apk")] = apk
            self.indexes[repository].append(record)
        write_file(self.pins, pins_text(self.minirootfs).encode("ascii"))
        self.built = True

    def _download(self, cache_dir, branch, repository, file_name, *, cache_name=None):
        self.downloads.append((branch, repository, file_name))
        data = self.served[(repository, file_name)]
        write_file(os.path.join(cache_dir, "dl", (cache_name or file_name) + ".part"), data)
        return data

    def _load_index(self, cache_dir, branch, repository, key_dir=None):
        self.index_calls.append((branch, repository))
        return list(self.indexes[repository])

    def _run_mke2fs(self, tree, image):
        info = os.lstat(image)
        self.mke2fs_calls.append(
            {
                "tree": tree, "image": image, "size": info.st_size,
                "mode": stat.S_IMODE(info.st_mode), "blocks": info.st_blocks,
                "snapshot": snapshot_tree(tree),
            }
        )
        if self.mke2fs_status == 0:
            with open(image, "r+b") as handle:
                handle.write(b"ext4 image marker")
        return subprocess.CompletedProcess(["mke2fs"], self.mke2fs_status, b"", self.mke2fs_stderr)

    def setUp_again(self):
        """A fresh Cache_Dir, image and package set for the next sub-case."""
        alpine.remove_tree(self.cache)
        alpine.remove_tree(self.out)
        self.packages = default_package_entries()
        self.built = False
        self.mke2fs_calls.clear()
        self.downloads.clear()
        self.index_calls.clear()

    # -- running ---------------------------------------------------------------

    def argv(self, *extra, cache=None, out=None):
        return ["--cache", cache or self.cache, "--pins", self.pins, "--out", out or self.out, *extra]

    def run_script(self, *extra, **options):
        """Run BR.main with stderr captured; return (status, stderr text)."""
        if not self.built:
            self.build_mirror()
        error = io.StringIO()
        with contextlib.redirect_stderr(error):
            status = BR.main(self.argv(*extra, **options))
        return status, error.getvalue()

    def run_ok(self, *extra, **options):
        status, text = self.run_script(*extra, **options)
        self.assertEqual((status, text), (0, ""))

    # -- assertions ------------------------------------------------------------

    def assert_clean_failure(self, status, text, *expect):
        self.assertEqual(status, 1, text)
        lines = text.splitlines()
        self.assertEqual(len(lines), 1, text)
        self.assertTrue(lines[0].startswith("build-rootfs.py: "), text)
        self.assertNotIn("Traceback", text)
        self.assertTrue(text.isascii() and text[:-1].isprintable(), ascii(text))
        self.assertNotIn(MARKER, text)
        for part in expect:
            self.assertIn(part, text)

    def tree_snapshot(self):
        tree = os.path.join(self.cache, "rootfs")
        return snapshot_tree(tree) if os.path.isdir(tree) else None

    def tree(self):
        """The Rootfs_Tree as {relative path: (kind, mode, payload)}."""
        return {rel: (kind, mode, payload) for rel, kind, mode, payload in self.tree_snapshot()}

    def assert_no_image(self):
        self.assertFalse(os.path.lexists(self.out))
        self.assertFalse(os.path.lexists(self.out + ".new"))

    def image_state(self):
        return read_image(self.out) if os.path.isfile(self.out) else None


# ===========================================================================
# 3. Tests
# ===========================================================================


class OptionTests(RootfsTestCase):
    """Requirement 14 criteria 1 to 6: bad options change nothing and fetch nothing."""

    def assert_option_error(self, argv, message=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                BR.main(argv)
        self.assertEqual(caught.exception.code, 2, err.getvalue())
        self.assertIn("build-rootfs.py:", err.getvalue())
        if message:
            self.assertIn(message, err.getvalue())
        self.assertEqual(out.getvalue(), "")
        self.assertFalse(os.path.lexists(self.cache), "Cache_Dir was created")
        self.assertEqual((self.downloads, self.index_calls, self.mke2fs_calls), ([], [], []))
        self.assert_no_image()

    def make_sources(self):
        source_dir = self.make_dir("srcdir")
        source_file = write_file(self.path("srcfile"), b"x")
        link = self.path("srclink")
        os.symlink(source_file, link)
        dir_link = self.path("srcdirlink")
        os.symlink(source_dir, dir_link)
        fifo = self.path("srcfifo")
        os.mkfifo(fifo)
        return source_dir, source_file, link, dir_link, fifo

    def test_option_error_gives_exit_2_and_changes_nothing_for_unknown_arguments(self):
        cases = {
            "unknown option": ["--bogus"],
            "unknown option with a value": ["--bogus", "x"],
            "positional argument": ["extra"],
            "abbreviated option": ["--cac", self.cache],
            "short option": ["-s", "3"],
            "missing cache value": ["--cache"],
            "missing pins value": ["--pins"],
            "missing out value": ["--out"],
            "missing pkg value": ["--pkg"],
            "missing store value": ["--store"],
            "extra with one argument": ["--extra", "only-one"],
            "extra with no argument": ["--extra"],
            "empty cache": ["--cache", ""],
            "empty out": ["--out", ""],
            "empty pins": ["--pins", ""],
        }
        for label, argv in cases.items():
            with self.subTest(label):
                full = argv if "--cache" in argv or "--cac" in argv else ["--cache", self.cache, *argv]
                self.assert_option_error(full)

    def test_option_error_gives_exit_2_for_bad_size_gb(self):
        for value in ["0", "65", "100", "-1", "+3", "3.5", "3e1", "x", "", " 3", "3 ", "0x10", "1" * 9,
                      chr(0x663), "\n3", "3\n"]:
            with self.subTest(value=value):
                self.assert_option_error(self.argv("--size-gb", value), "--size-gb")

    def test_size_gb_accepts_1_to_64_as_decimal_integer(self):
        for text, number in [("1", 1), ("3", 3), ("64", 64), ("007", 7), ("010", 10)]:
            with self.subTest(text=text):
                self.assertEqual(BR.parse_options(self.argv("--size-gb", text)).size_gb, number)
        self.assertEqual(BR.parse_options(self.argv()).size_gb, 3)

    def test_option_error_gives_exit_2_for_bad_pkg_names(self):
        for name in ["", "-x", ".x", "_x", "+x", ":x", "a b", "a/b", "a;b", "a=1", "a>1", "a~1", "a\n", "a$b",
                     "a" + chr(233), "a*", "a'b", "a|b", "$(x)", "--pkg"]:
            with self.subTest(name=name):
                self.assert_option_error(self.argv("--pkg", name), "--pkg")

    def test_pkg_accepts_names_and_provided_tokens_and_keeps_their_order(self):
        names = ["git", "g++", "so:libc.musl-aarch64.so.1", "cmd:sh", "a", "A9", "py3-pip", "lib+x.y_z", "9p"]
        args = BR.parse_options(self.argv(*[x for name in names for x in ("--pkg", name)]))
        self.assertEqual(args.pkg, names)
        self.assertEqual(BR.parse_options(self.argv()).pkg, [])

    def test_option_error_gives_exit_2_for_a_bad_store(self):
        source_dir, source_file, link, dir_link, fifo = self.make_sources()
        for label, store in {
            "missing": self.path("nowhere"),
            "a file": source_file,
            "a symlink to a file": link,
            "a symlink to a directory": dir_link,
            "a FIFO": fifo,
            "empty": "",
        }.items():
            with self.subTest(label):
                self.assert_option_error(self.argv("--store", store))
        self.assertEqual(BR.parse_options(self.argv("--store", source_dir)).store, source_dir)

    def test_option_error_gives_exit_2_for_a_bad_extra_source(self):
        source_dir, source_file, link, dir_link, fifo = self.make_sources()
        for label, source in {
            "missing": self.path("nowhere"),
            "a symlink to a file": link,
            "a symlink to a directory": dir_link,
            "a FIFO": fifo,
            "empty": "",
        }.items():
            with self.subTest(label):
                self.assert_option_error(self.argv("--extra", source, "/opt/x"))
        args = BR.parse_options(self.argv("--extra", source_file, "/opt/f", "--extra", source_dir, "/opt/d"))
        self.assertEqual(args.extra, [[source_file, "/opt/f"], [source_dir, "/opt/d"]])

    def test_option_error_gives_exit_2_for_a_bad_extra_destination(self):
        source = write_file(self.path("srcfile"), b"x")
        for dest in ["", "etc/x", "x", "./etc/x", "/", "//", "/a/./b", "/a/../b", "/..", "/.", "/a//b", "/a/",
                     "//a", "/proc", "/proc/x", "/sys", "/sys/kernel/x", "/dev", "/dev/null", "/workspace",
                     "/workspace/project", "/a\x00b"]:
            with self.subTest(dest=dest):
                self.assert_option_error(self.argv("--extra", source, dest), "--extra destination")

    def test_extra_destination_accepts_other_absolute_paths(self):
        source = write_file(self.path("srcfile"), b"x")
        for dest in ["/opt/x", "/etc/hosts", "/a", "/procfs", "/sysroot/x", "/devices/x", "/workspace2",
                     "/workspaces/x", "/tmp/Proc", "/opt/proc", "/usr/local/bin/tool.sh"]:
            with self.subTest(dest=dest):
                self.assertEqual(BR.parse_options(self.argv("--extra", source, dest)).extra, [[source, dest]])

    def test_option_error_gives_exit_2_for_a_bad_out(self):
        a_file = write_file(self.path("afile"), b"x")
        self.make_dir("adir")
        cases = {
            "an existing directory": self.path("adir"),
            "the working directory": ".",
            "a parent that does not exist": self.path("nowhere", "rootfs.img"),
            "a parent that is a file": os.path.join(a_file, "rootfs.img"),
        }
        for label, out in cases.items():
            with self.subTest(label):
                self.assert_option_error(self.argv(out=out), "--out")

    def test_out_defaults_to_rootfs_img_in_the_cache_and_may_be_a_new_or_existing_file(self):
        args = BR.parse_options(["--cache", self.cache, "--pins", self.pins])
        self.assertEqual(args.out, os.path.join(self.cache, "rootfs.img"))
        existing = write_file(self.path("out", "existing.img"), b"old")
        self.assertEqual(BR.parse_options(self.argv(out=existing)).out, existing)
        link = self.path("out", "link.img")
        os.symlink(existing, link)
        self.assertEqual(BR.parse_options(self.argv(out=link)).out, link)
        previous = os.getcwd()
        os.chdir(self.path("out"))
        try:
            self.assertEqual(BR.parse_options(self.argv(out="bare.img")).out, "bare.img")
        finally:
            os.chdir(previous)

    def test_default_cache_and_pins_come_from_the_script_path_not_the_working_directory(self):
        args = BR.build_parser().parse_args([])
        self.assertEqual(args.cache, os.path.join(_HERE, "cache"))
        self.assertEqual(args.pins, os.path.join(_HERE, "pins", "PINS"))
        previous = os.getcwd()
        os.chdir(self.tmp)
        try:
            args = BR.build_parser().parse_args([])
        finally:
            os.chdir(previous)
        self.assertEqual(args.cache, os.path.join(_HERE, "cache"))

    def test_help_prints_usage_to_stdout_and_exits_0_and_creates_nothing(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                BR.main(["--cache", self.cache, "--help"])
        self.assertEqual(caught.exception.code, 0)
        for option in ("--pkg", "--store", "--extra", "--size-gb", "--out", "--cache", "--pins"):
            self.assertIn(option, out.getvalue())
        self.assertIn("usage: build-rootfs.py", out.getvalue())
        self.assertEqual(err.getvalue(), "")
        self.assertFalse(os.path.lexists(self.cache))

    def test_missing_mke2fs_ends_with_exit_1_and_downloads_nothing(self):
        self.build_mirror()
        not_executable = write_file(self.path("bin", "plain"), b"x", 0o644)
        a_directory = self.make_dir("bin", "adir")
        for label, tool in {
            "missing": self.path("bin", "nowhere"),
            "not executable": not_executable,
            "a directory": a_directory,
        }.items():
            with self.subTest(label):
                with mock.patch.object(BR, "MKE2FS", tool):
                    status, text = self.run_script()
                self.assert_clean_failure(status, text, "brew install e2fsprogs", tool)
                self.assertEqual((self.downloads, self.index_calls, self.mke2fs_calls), ([], [], []))
                self.assertFalse(os.path.lexists(self.cache), "nothing may be created before the check")
                self.assert_no_image()

    def test_mke2fs_may_be_a_symlink_to_an_executable_file(self):
        link = self.path("bin", "mke2fs-link")
        os.symlink(self.path("bin", "mke2fs"), link)
        self.patch_object(BR, "MKE2FS", link)
        self.run_ok()

    def test_constants_name_the_homebrew_programs(self):
        source = read_file(SCRIPT_PATH).decode("utf-8")
        self.assertIn('MKE2FS = "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs"', source)
        self.assertIn('FSCK_EXT4 = "/opt/homebrew/opt/e2fsprogs/sbin/fsck.ext4"', source)

    def test_cache_gets_a_dl_directory_and_an_exact_go_mod(self):
        self.run_ok()
        self.assertEqual(read_file(os.path.join(self.cache, "go.mod")), b"module cache\n")
        self.assertTrue(os.path.isdir(os.path.join(self.cache, "dl")))
        os.chmod(os.path.join(self.cache, "go.mod"), 0o644)
        write_file(os.path.join(self.cache, "go.mod"), b"module other\n")
        self.run_ok()
        self.assertEqual(read_file(os.path.join(self.cache, "go.mod")), b"module cache\n")

    def test_bad_pins_end_with_exit_1_and_create_no_cache(self):
        self.build_mirror()
        write_file(self.pins, b"ALPINE_BRANCH=v3.99\n")
        status, text = self.run_script()
        self.assert_clean_failure(status, text)
        self.assertFalse(os.path.lexists(self.cache))
        self.assertEqual(self.downloads, [])


class ProgramTests(HermeticTestCase):
    """The script run as a program: one process each (the status and stderr reach the caller)."""

    def run_program(self, *argv):
        return run_tool([sys.executable, "-B", SCRIPT_PATH, *argv], cwd=self.tmp, timeout=60)

    def test_program_with_an_unknown_option_exits_2_and_writes_nothing(self):
        done = self.run_program("--bogus")
        self.assertEqual(done.returncode, 2)
        self.assertIn(b"build-rootfs.py: error:", done.stderr)
        self.assertEqual(os.listdir(self.tmp), [])

    def test_program_help_exits_0(self):
        done = self.run_program("--help")
        self.assertEqual(done.returncode, 0)
        self.assertIn(b"usage: build-rootfs.py", done.stdout)
        self.assertEqual(os.listdir(self.tmp), [])

    def test_program_with_a_bad_pins_file_exits_1_with_one_line(self):
        pins = write_file(self.path("bad-pins"), b"ALPINE_BRANCH=v3.99\n")
        cache = self.path("cache-bad")
        done = self.run_program("--cache", cache, "--pins", pins, "--out", self.path("rootfs.img"))
        self.assertEqual(done.returncode, 1, done.stderr)
        lines = done.stderr.decode().splitlines()
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith("build-rootfs.py: "), lines)
        self.assertNotIn(b"Traceback", done.stderr)
        self.assertFalse(os.path.lexists(cache))


class MinirootfsTests(RootfsTestCase):
    """Requirement 14 criteria 8 to 10: the minirootfs is hashed from the bytes that are extracted."""

    def extracted_names(self):
        names = []
        real = alpine.extract_member

        def extract(root, member, *args, **kwargs):
            names.append(member.name)
            return real(root, member, *args, **kwargs)

        self.patch_object(alpine, "extract_member", extract)
        return names

    def test_minirootfs_with_the_pinned_digest_is_downloaded_once_and_kept_in_dl(self):
        self.run_ok()
        self.assertEqual(self.downloads[0], (PINS_BRANCH, None, MINIROOTFS_NAME))
        self.assertEqual(read_file(os.path.join(self.cache, "dl", MINIROOTFS_NAME)), self.minirootfs)
        self.assertEqual(os.listdir(os.path.join(self.cache, "dl")).count(MINIROOTFS_NAME + ".part"), 0)

    def test_minirootfs_in_the_cache_is_not_downloaded_again_and_is_hashed_again(self):
        self.run_ok()
        self.downloads.clear()
        reads = []
        real = alpine._read_capped
        self.patch_object(
            alpine, "_read_capped", lambda path, name: (reads.append(name), real(path, name))[1]
        )
        self.run_ok()
        self.assertNotIn((PINS_BRANCH, None, MINIROOTFS_NAME), self.downloads)
        self.assertEqual(reads.count(MINIROOTFS_NAME), 1, "the file is read once on every run")

    def test_minirootfs_that_changed_in_the_cache_is_refused_removed_and_extracts_nothing(self):
        self.run_ok()
        cached = os.path.join(self.cache, "dl", MINIROOTFS_NAME)
        write_file(cached, self.minirootfs[:-1] + bytes([self.minirootfs[-1] ^ 1]))
        before = self.image_state()
        names = self.extracted_names()
        shutil.rmtree(os.path.join(self.cache, "rootfs"))
        status, text = self.run_script()
        self.assert_clean_failure(status, text, MINIROOTFS_NAME)
        self.assertFalse(os.path.lexists(cached))
        self.assertEqual(names, [])
        self.assertFalse(os.path.lexists(os.path.join(self.cache, "rootfs")))
        self.assertEqual(self.image_state(), before)

    def test_minirootfs_with_a_wrong_digest_is_removed_ends_with_exit_1_and_creates_no_image(self):
        self.build_mirror()
        names = self.extracted_names()
        wrong = gz(make_tar([f("etc/other", b"not the pinned archive")], end_blocks=False))
        self.served[(None, MINIROOTFS_NAME)] = wrong
        status, text = self.run_script()
        self.assert_clean_failure(status, text, MINIROOTFS_NAME, "MINIROOTFS_SHA256")
        self.assertEqual(os.listdir(os.path.join(self.cache, "dl")), [])
        self.assertEqual(names, [])
        self.assertFalse(os.path.lexists(os.path.join(self.cache, "rootfs")))
        self.assertEqual(self.mke2fs_calls, [])
        self.assert_no_image()

    def test_minirootfs_wrong_digest_leaves_an_existing_image_unchanged(self):
        self.run_ok()
        before = self.image_state()
        self.assertIsNotNone(before)
        self.packages = default_package_entries()
        self.build_mirror()
        self.served[(None, MINIROOTFS_NAME)] = self.minirootfs + b"x"
        os.unlink(os.path.join(self.cache, "dl", MINIROOTFS_NAME))
        status, text = self.run_script()
        self.assert_clean_failure(status, text, MINIROOTFS_NAME)
        self.assertEqual(self.image_state(), before)

    def test_minirootfs_is_extracted_only_from_the_bytes_that_were_hashed(self):
        self.build_mirror()
        self.run_ok()
        cached = os.path.join(self.cache, "dl", MINIROOTFS_NAME)
        other = gz(make_tar([f("etc/swapped-in", b"x")], end_blocks=False))
        real = alpine._read_capped

        def read_then_swap(path, name):
            data = real(path, name)
            if name == MINIROOTFS_NAME:
                write_file(path, other)  # a second read of the file would now see other bytes
            return data

        self.patch_object(alpine, "_read_capped", read_then_swap)
        self.run_ok()
        self.assertNotIn("etc/swapped-in", self.tree())
        self.assertIn("etc/os-release", self.tree())
        self.assertEqual(read_file(cached), other)

    def test_minirootfs_that_is_not_one_complete_gzip_stream_is_refused(self):
        self.build_mirror()
        for label, bad in {
            "bytes after the stream": self.minirootfs + gz(b"more"),
            "a stream that stops early": self.minirootfs[:-6],
            "plain text": b"this is not gzip",
        }.items():
            with self.subTest(label):
                write_file(self.pins, pins_text(bad).encode("ascii"))
                self.served[(None, MINIROOTFS_NAME)] = bad
                alpine.remove_tree(os.path.join(self.cache, "dl"))
                status, text = self.run_script()
                self.assert_clean_failure(status, text)
                self.assertEqual(self.mke2fs_calls, [])
                self.assertFalse(os.path.lexists(os.path.join(self.cache, "rootfs", "etc")))


class MinirootfsTamperPropertyTests(HermeticTestCase):
    """Property 13: Minirootfs tamper (requirement 14 criterion 11).

    **Validates: Requirements 14.11**
    """

    SEED = 0x9115_000D

    @staticmethod
    def archives():
        rng = random.Random(MinirootfsTamperPropertyTests.SEED)
        small = gz(make_tar([f("etc/os-release", b"NAME=x\n"), d("bin")], end_blocks=False))
        noisy = gz(make_tar([f("blob", bytes(rng.getrandbits(8) for _ in range(150)))]))
        return [small, noisy]

    # Feature: guest-image, Property 13: Minirootfs tamper
    def test_minirootfs_tamper_property(self):
        for archive in self.archives():
            digest = hashlib.sha256(archive).hexdigest()
            self.assertEqual(BR.verify_minirootfs(archive, digest), archive)  # the unmodified archive passes
            self.assertGreater(len(archive), 100)
            for position in range(len(archive)):
                tampered = bytearray(archive)
                tampered[position] ^= 0xFF  # the bitwise complement of the byte
                with self.assertRaises(alpine.VerificationError, msg=f"byte {position} of {len(archive)}"):
                    BR.verify_minirootfs(bytes(tampered), digest)

    def test_minirootfs_tamper_generator_changes_every_byte(self):
        for archive in self.archives():
            for position in range(len(archive)):
                self.assertNotEqual(archive[position] ^ 0xFF, archive[position])

    def test_minirootfs_digest_comparison_is_exact(self):
        archive = self.archives()[0]
        digest = hashlib.sha256(archive).hexdigest()
        for wrong in (digest.upper(), digest[:-1], digest + "0", "", digest[:-1] + ("0" if digest[-1] != "0" else "1")):
            with self.subTest(wrong=wrong[:10]), self.assertRaises(alpine.VerificationError):
                BR.verify_minirootfs(archive, wrong)


class MinirootfsFlowTamperTests(RootfsTestCase):
    def test_flow_refuses_the_minirootfs_with_any_one_byte_complemented(self):
        self.build_mirror()
        original = self.minirootfs
        self.run_ok()
        os.unlink(self.out)
        for position in range(0, len(original), 5):
            with self.subTest(position=position):
                tampered = bytearray(original)
                tampered[position] ^= 0xFF
                self.served[(None, MINIROOTFS_NAME)] = bytes(tampered)
                alpine.remove_tree(os.path.join(self.cache, "dl", MINIROOTFS_NAME))
                status, text = self.run_script()
                self.assert_clean_failure(status, text, MINIROOTFS_NAME)
                self.assert_no_image()


class ResolverTests(HermeticTestCase):
    """Requirement 15: the closure and the order of choice, on pure data."""

    def setUp(self):
        super().setUp()
        self.forbid_processes()

    @staticmethod
    def names(records):
        return [record.P for record in records]

    def test_default_package_list_holds_the_ten_names_in_order(self):
        self.assertEqual(BR.DEFAULT_PACKAGE_LIST, DEFAULT_NAMES)
        self.assertEqual(len(set(BR.DEFAULT_PACKAGE_LIST)), 10)
        self.assertIsInstance(BR.DEFAULT_PACKAGE_LIST, tuple)

    def test_request_list_is_the_defaults_then_the_extra_names_without_duplicates(self):
        self.assertEqual(BR.request_list([]), list(DEFAULT_NAMES))
        self.assertEqual(
            BR.request_list(["zz", "git", "aa", "zz", "npm", "aa", "bb"]), [*DEFAULT_NAMES, "zz", "aa", "bb"]
        )

    def test_resolve_positive_control_returns_the_closure_sorted_with_each_record_once(self):
        main = [
            rec("app", deps=["lib-b", "lib-a>=1.2", "so:libx.so.1"]),
            rec("lib-b", deps=["lib-a"]),
            rec("lib-a"),
            rec("libx", provides=["so:libx.so.1=1.0"]),
            rec("unrelated", deps=["lib-a"]),
        ]
        resolved = BR.resolve(["app"], main, [])
        self.assertEqual(self.names(resolved), ["app", "lib-a", "lib-b", "libx"])
        self.assertEqual(resolved[0], main[0])

    def test_resolve_closure_names_the_repository_of_each_record(self):
        main = [rec("app", deps=["cmd:tool"])]
        community = [rec("toolpkg", provides=["cmd:tool"])]
        self.assertEqual(
            [(repository, record.P) for repository, record in BR.resolve_closure(["app"], main, community)],
            [("main", "app"), ("community", "toolpkg")],
        )

    def test_resolve_install_order_is_ascending_in_byte_order(self):
        names = ["b", "B", "a-b", "a.b", "a", "a+b", "Z", "z"]
        resolved = BR.resolve(names, [rec(name) for name in names], [])
        self.assertEqual(self.names(resolved), sorted(names, key=lambda name: name.encode()))
        self.assertEqual(self.names(resolved)[:3], ["B", "Z", "a"])

    def test_resolve_prefers_main_over_community(self):
        main = [rec("tool")]
        community = [rec("tool", k=99), rec("other", provides=["tool"], k=99)]
        for first, second in ((main, community), (list(reversed(main)), list(reversed(community)))):
            repositories = [(r, record.P) for r, record in BR.resolve_closure(["tool"], first, second)]
            self.assertEqual(repositories, [("main", "tool")])
        provider_main = [rec("provider", provides=["cmd:x"], k=0)]
        provider_community = [rec("zzz", provides=["cmd:x"], k=50), rec("cmd:x", k=50)]
        self.assertEqual(self.names(BR.resolve(["cmd:x"], provider_main, provider_community)), ["provider"])

    def test_resolve_prefers_the_record_named_like_the_token_over_a_provider(self):
        records = [rec("zzz-provider", provides=["foo"], k=100), rec("foo"), rec("aaa-provider", provides=["foo"], k=100)]
        for shuffled in (records, records[::-1], records[1:] + records[:1]):
            self.assertEqual(self.names(BR.resolve(["foo"], shuffled, [])), ["foo"])

    def test_resolve_prefers_the_larger_provider_priority(self):
        records = [rec("alpha", provides=["cmd:sh"], k=1), rec("beta", provides=["cmd:sh"], k=5), rec("gamma", provides=["cmd:sh"], k=3)]
        for shuffled in (records, records[::-1]):
            self.assertEqual(self.names(BR.resolve(["cmd:sh"], shuffled, [])), ["beta"])
        pair = [rec("a", provides=["cmd:sh"], k=0), rec("b", provides=["cmd:sh"], k=-1)]
        self.assertEqual(self.names(BR.resolve(["cmd:sh"], pair, [])), ["a"])

    def test_resolve_breaks_a_tie_by_the_smaller_name_in_byte_order(self):
        for names, winner in ((["bb", "ba", "bc"], "ba"), (["a", "B"], "B"), (["x-1", "x.1"], "x-1"), (["a1", "a"], "a")):
            records = [rec(name, provides=["cmd:t"]) for name in names]
            for shuffled in (records, records[::-1]):
                with self.subTest(names=names):
                    self.assertEqual(self.names(BR.resolve(["cmd:t"], shuffled, [])), [winner])

    def test_resolve_with_two_records_of_the_same_name_in_one_repository_is_ambiguous(self):
        twins = [rec("dup", version="1-r0"), rec("dup", version="2-r0")]
        providers = [rec("one", provides=["cmd:t"]), rec("one", provides=["cmd:t"], version="2-r0")]
        for label, main, community, token in (
            ("community", [], twins, "dup"),
            ("main", twins, [], "dup"),
            ("providers", [], providers, "cmd:t"),
        ):
            with self.subTest(label), self.assertRaises(BR.ResolutionError) as caught:
                BR.resolve([token], main, community)
            self.assertIn("ambiguous", str(caught.exception))
            self.assertIn(repr(token), str(caught.exception))

    def test_resolve_ambiguity_applies_only_to_the_first_two_candidates(self):
        main = [rec("dup")]
        community = [rec("dup", version="1-r0"), rec("dup", version="2-r0")]
        self.assertEqual(self.names(BR.resolve(["dup"], main, community)), ["dup"])
        records = [rec("exact"), rec("other", provides=["exact"], k=9), rec("other", provides=["exact"], k=9, version="2-r0")]
        self.assertEqual(self.names(BR.resolve(["exact"], records, [])), ["exact"])
        twins = [rec("dup", provides=["cmd:t"]), rec("dup", provides=["cmd:t"], version="2-r0"), rec("solo", provides=["cmd:t"])]
        with self.assertRaises(BR.ResolutionError):
            BR.resolve(["cmd:t"], twins, [])

    def test_resolve_a_record_that_provides_its_own_name_is_not_ambiguous(self):
        main = [rec("self", provides=["self", "self=1.0", "cmd:self"])]
        self.assertEqual(self.names(BR.resolve(["self", "cmd:self"], main, [])), ["self"])

    def test_resolve_with_a_missing_requested_name_names_the_token_and_the_request(self):
        with self.assertRaises(BR.ResolutionError) as caught:
            BR.resolve(["absent"], [rec("present")], [])
        self.assertIn("'absent'", str(caught.exception))
        self.assertIn("package request", str(caught.exception))

    def test_resolve_with_a_missing_dependency_names_the_token_and_the_package(self):
        with self.assertRaises(BR.ResolutionError) as caught:
            BR.resolve(["needy"], [rec("needy", deps=["lib-ok", "so:libgone.so.2>=2"]), rec("lib-ok")], [])
        text = str(caught.exception)
        self.assertIn("'so:libgone.so.2'", text)
        self.assertIn("'needy'", text)

    def test_resolve_skips_tokens_that_start_with_an_exclamation_mark(self):
        main = [rec("app", deps=["!conflict", "!also-missing>1", "lib"]), rec("lib"), rec("conflict")]
        self.assertEqual(self.names(BR.resolve(["app"], main, [])), ["app", "lib"])

    def test_resolve_strips_version_parts_at_the_first_operator(self):
        main = [
            rec("app", deps=["lib-eq=1.0", "lib-ge>=2", "lib-gt>3", "lib-lt<4", "lib-tilde~5", "lib-mixed>=1<2=3"]),
            rec("lib-eq", provides=["cmd:eq=1.0"]), rec("lib-ge"), rec("lib-gt"), rec("lib-lt"), rec("lib-tilde"),
            rec("lib-mixed"), rec("viaprov", provides=["tok~9", "tok2>=1"]),
        ]
        self.assertEqual(
            self.names(BR.resolve(["app", "tok", "tok2", "cmd:eq"], main, [])),
            ["app", "lib-eq", "lib-ge", "lib-gt", "lib-lt", "lib-mixed", "lib-tilde", "viaprov"],
        )
        self.assertEqual(BR.strip_version("a=b<c"), "a")
        self.assertEqual(BR.strip_version("so:lib.so.1~2"), "so:lib.so.1")
        self.assertEqual(BR.strip_version("plain"), "plain")
        self.assertEqual(BR.strip_version(">=1"), "")

    def test_resolve_does_not_compare_versions(self):
        main = [rec("app", deps=["lib>=99.0"]), rec("lib", version="0.1-r0")]
        self.assertEqual(self.names(BR.resolve(["app"], main, [])), ["app", "lib"])

    def test_resolve_ends_on_a_dependency_cycle_and_lists_each_record_once(self):
        main = [rec("a", deps=["b"]), rec("b", deps=["c"]), rec("c", deps=["a", "b", "c"]), rec("d", deps=["d"])]
        self.assertEqual(self.names(BR.resolve(["a", "d"], main, [])), ["a", "b", "c", "d"])
        self.assertEqual(self.names(BR.resolve(["d"], main, [])), ["d"])

    def test_resolve_requested_names_repeated_give_each_record_once(self):
        self.assertEqual(self.names(BR.resolve(["a", "a", "cmd:a"], [rec("a", provides=["cmd:a"])], [])), ["a"])

    def test_resolve_uses_only_the_indexes_it_is_given(self):
        before = snapshot_tree(self.root)
        BR.resolve(["a"], [rec("a")], [])
        self.assertEqual(snapshot_tree(self.root), before)
        with self.assertRaises(BR.ResolutionError):
            BR.resolve(["a"], [], [])


class ResolutionPermutationPropertyTests(HermeticTestCase):
    """Property 14: Dependency-resolution permutation invariance (requirement 15 criterion 9).

    **Validates: Requirements 15.4, 15.7, 15.8, 15.9**
    """

    SEED = 0x9115_000E
    CASES = 250
    POOL = [f"{prefix}{number}" for prefix in ("p", "Q", "lib", "x-") for number in range(7)]

    @classmethod
    def _case(cls, rng):
        count = rng.randrange(3, 16)
        names = rng.sample(cls.POOL, count)
        return {
            "seed": rng.getrandbits(32),
            "names": names,
            "in_both": sorted(rng.sample(names, rng.randrange(0, min(4, count) + 1))),
            "cycle": rng.random() < 0.5,
            "requests": rng.randrange(1, 4),
        }

    @classmethod
    def _indexes(cls, case):
        """(main, community, requested) for a case; every token is supplied, so nothing is missing."""
        rng = random.Random(case["seed"])
        names = case["names"]
        records = []
        provided = {}
        for name in names:
            provided[name] = [f"cmd:{name}" + rng.choice(["", "=1.0", ">2"])] if rng.random() < 0.6 else []
            if rng.random() < 0.3:
                provided[name].append(f"alias-{rng.randrange(3)}")  # shared by several records, so a choice is made
        for position, name in enumerate(names):
            provides = provided[name]
            deps = []
            later = names if case["cycle"] else names[position + 1:]
            for _ in range(rng.randrange(0, 4) if later else 0):
                target = rng.choice(later)
                forms = [target, f"{target}>=1.0", f"{target}~2"]
                if any(token.startswith("cmd:") for token in provided[target]):
                    forms.append(f"cmd:{target}")
                deps.append(rng.choice(forms))
            if rng.random() < 0.3:
                deps.append(f"alias-{rng.randrange(3)}")
            if rng.random() < 0.3:
                deps.append("!" + rng.choice(["nothing-at-all", rng.choice(names)]))
            records.append(rec(name, deps=deps, provides=provides, k=rng.randrange(0, 4)))
        main, community = [], []
        for record in records:
            if record.P in case["in_both"]:
                main.append(record)
                community.append(dataclasses.replace(record, k=record.k + 1, V="2.0-r0"))
            elif rng.random() < 0.6:
                main.append(record)
            else:
                community.append(record)
        for number in range(3):
            main.append(rec(f"alias-holder-{number}", provides=[f"alias-{number}"], k=rng.randrange(0, 4)))
        pool = names + [f"cmd:{name}" for name in names if provided[name] and provided[name][0].startswith("cmd:")]
        pool += ["alias-0", "alias-1", "alias-2"]
        return main, community, rng.sample(pool, case["requests"])

    @staticmethod
    def _supplies(record, token):
        return token == record.P or token in {BR.strip_version(t) for t in record.p}

    def _check(self, case):
        main, community, requested = self._indexes(case)
        closure = BR.resolve_closure(requested, main, community)
        order = [record.P.encode() for _, record in closure]
        self.assertEqual(order, sorted(order), "the Install_Order is sorted by P in byte order")
        self.assertEqual(len(set(closure)), len(closure), "no record twice")
        for name in requested:
            self.assertTrue(any(self._supplies(record, name) for _, record in closure), name)
        for _, record in closure:
            for token in record.D:
                if not token.startswith("!"):
                    stripped = BR.strip_version(token)
                    self.assertTrue(
                        any(self._supplies(other, stripped) for _, other in closure), (record.P, token)
                    )
        rng = random.Random(case["seed"] ^ 0x5A5A)
        for _ in range(4):
            shuffled_main, shuffled_community = list(main), list(community)
            rng.shuffle(shuffled_main)
            rng.shuffle(shuffled_community)
            again = BR.resolve_closure(list(requested), shuffled_main, shuffled_community)
            self.assertEqual(again, closure)
            self.assertEqual(set(again), set(closure))
            self.assertEqual(
                [r.P for r in BR.resolve(requested, shuffled_main, shuffled_community)],
                [record.P for _, record in closure],
            )

    # Feature: guest-image, Property 14: Dependency-resolution permutation invariance
    def test_resolution_permutation_invariance_property(self):
        self._for_all(self.SEED, self.CASES, self._case, self._check)

    def test_resolution_generator_covers_cycles_choices_and_both_repositories(self):
        rng = random.Random(self.SEED)
        cases = [self._case(rng) for _ in range(self.CASES)]
        self.assertGreaterEqual(len(cases), 200)
        cyclic = both = choices = 0
        sizes = set()
        for case in cases:
            main, community, _ = self._indexes(case)
            graph = {}
            for record in main + community:
                graph.setdefault(record.P, set()).update(
                    BR.strip_version(t).removeprefix("cmd:") for t in record.D if not t.startswith("!")
                )
            sizes.add(len(case["names"]))
            both += bool(case["in_both"])
            owners = {}
            for record in main + community:
                for token in {record.P, *(BR.strip_version(t) for t in record.p)}:
                    owners.setdefault(token, set()).add(record.P)
            choices += any(len(names) > 1 for names in owners.values())

            def reaches(start):
                seen, stack = set(), [start]
                while stack:
                    for target in graph.get(stack.pop(), ()):
                        if target == start:
                            return True
                        if target in graph and target not in seen:
                            seen.add(target)
                            stack.append(target)
                return False

            cyclic += any(reaches(name) for name in graph)
        self.assertGreater(cyclic, 50)
        self.assertGreater(both, 50)
        self.assertGreater(choices, 50)
        self.assertGreater(len(sizes), 8)


@contextlib.contextmanager
def process_umask(mask):
    previous = os.umask(mask)
    try:
        yield
    finally:
        os.umask(previous)


class AssemblyTestCase(RootfsTestCase):
    """Adds helpers for tests that run the whole build and look at the tree."""

    def log_archives(self):
        """Record, for each tar the builder extracts, the package it came from, in order."""
        order = []
        real = alpine.members_from_tar

        def members(tar_bytes):
            result = real(tar_bytes)
            label = "minirootfs"
            for member in result:
                if member.name == ".PKGINFO":
                    label = member.reader().decode().split()[2]
            order.append(label)
            return result

        self.patch_object(alpine, "members_from_tar", members)
        return order

    def install_previous_image(self):
        write_file(self.out, b"previous image bytes")
        return b"previous image bytes"

    def assert_assembly_failure(self, *expect, extra=()):
        """Run with a previous image in place; the run must fail cleanly and leave the image alone."""
        previous = self.install_previous_image()
        status, text = self.run_script(*extra)
        self.assert_clean_failure(status, text, *expect)
        self.assertEqual(read_image(self.out), previous)
        self.assertFalse(os.path.lexists(self.out + ".new"))
        self.assertEqual(self.mke2fs_calls, [])
        return text


class AssemblyTests(AssemblyTestCase):
    """Requirement 16 criteria 1 to 6, 9 and 11."""

    def test_assembly_positive_control_builds_the_expected_tree_and_image(self):
        order = self.log_archives()
        self.run_ok()
        expected_order = ["minirootfs"] + sorted(
            [*DEFAULT_NAMES, "php84", "zlib"], key=lambda name: name.encode()
        )
        self.assertEqual(order, expected_order)
        tree = self.tree()
        self.assertEqual(tree["etc/os-release"], ("f", 0o644, b"NAME=synthetic\n"))
        self.assertEqual(tree["bin/busybox"], ("f", 0o755, b"busybox binary"))  # a package replaced the minirootfs file
        self.assertEqual(tree["bin/sh"], ("l", 0, "busybox"))
        self.assertEqual(tree["usr/bin/npm"], ("l", 0, "../lib/node_modules/npm/bin/npm-cli.js"))
        self.assertEqual(tree["etc/shared"][2], b"musl", "the last writer in Install_Order wins")
        self.assertEqual(tree["usr/bin/php"][2], b"php", "a community package reached through a dependency")
        self.assertEqual(tree["lib/libz.so.1"][2], b"zlib")
        self.assertEqual(tree["etc/alpine-release"][2], b"3.99.7\n")
        for rel in tree:
            self.assertFalse(rel.startswith("."), rel)
            self.assertNotIn("/.", "/" + rel)
        self.assertEqual(self.index_calls, [(PINS_BRANCH, "main"), (PINS_BRANCH, "community")])
        downloaded = sorted(name for _, _, name in self.downloads)
        self.assertEqual(
            downloaded,
            sorted([MINIROOTFS_NAME, *(f"{n}-1.0-r0.apk" for n in [*DEFAULT_NAMES, "php84", "zlib"])]),
        )
        self.assertEqual(len(self.mke2fs_calls), 1)
        call = self.mke2fs_calls[0]
        self.assertEqual(call["tree"], os.path.join(self.cache, "rootfs"))
        self.assertEqual(call["image"], self.out + ".new")
        self.assertEqual(call["snapshot"], self.tree_snapshot())
        self.assertTrue(read_image(self.out).startswith(b"ext4 image marker"))
        self.assertFalse(os.path.lexists(self.out + ".new"))

    def test_assembly_runs_no_extracted_script_and_skips_dot_prefixed_members(self):
        written = []
        real = alpine.extract_member
        self.patch_object(
            alpine, "extract_member",
            lambda root, member, *a, **k: (written.append(member.name), real(root, member, *a, **k))[1],
        )
        self.run_ok()  # forbid_processes() makes any process start fail the test
        self.assertEqual([name for name in written if first_component_hidden(name)], [])
        self.assertFalse(os.path.lexists(os.path.join("/tmp", MARKER)))
        tree = self.tree()
        for name in (".PKGINFO", ".post-install", ".SIGN.RSA.synthetic.rsa.pub"):
            self.assertNotIn(name, tree)
        self.assertEqual(self.process_attempts, [])

    def test_first_component_is_hidden_looks_at_the_first_component_after_dot_slash(self):
        for name in [".PKGINFO", "./.PKGINFO", "././.post-install", ".SIGN.RSA.x.pub", ".hidden/dir/file", "."]:
            with self.subTest(name=name):
                self.assertTrue(BR.first_component_is_hidden(name))
        for name in ["etc/.hidden", "usr/bin/.x", "./etc/.x", "a.b", "etc", "", "./"]:
            with self.subTest(name=name):
                self.assertFalse(BR.first_component_is_hidden(name))

    def test_assembly_with_a_symlink_at_the_rootfs_path_ends_with_exit_1_and_removes_nothing(self):
        outside = self.make_dir("outside")
        write_file(os.path.join(outside, "sentinel"), b"keep me")
        os.makedirs(self.cache)
        os.symlink(outside, os.path.join(self.cache, "rootfs"))
        self.assert_assembly_failure("is a symlink")
        self.assertTrue(os.path.islink(os.path.join(self.cache, "rootfs")))
        self.assertEqual(snapshot_tree(outside), [("sentinel", "f", 0o644, b"keep me")])

    def test_assembly_removes_an_older_tree_including_read_only_directories(self):
        old = os.path.join(self.cache, "rootfs")
        write_file(os.path.join(old, "stale-file"), b"stale")
        write_file(os.path.join(old, "deep", "deeper", "stale"), b"stale")
        os.chmod(os.path.join(old, "deep", "deeper"), 0o500)
        os.chmod(os.path.join(old, "deep"), 0o500)
        outside = self.make_dir("outside")
        os.symlink(outside, os.path.join(old, "link-out"))
        self.run_ok()
        tree = self.tree()
        for rel in tree:
            self.assertNotIn("stale", rel)
            self.assertNotIn("deep", rel)
            self.assertNotIn("link-out", rel)
        self.assertEqual(os.listdir(outside), [])

    def test_assembly_with_a_directory_and_a_non_directory_at_one_path_ends_with_exit_1(self):
        for label, (first, later) in {
            "a directory first and a file later": (d("usr/share/thing"), f("usr/share/thing", b"x")),
            "a file first and a directory later": (f("usr/share/thing", b"x"), d("usr/share/thing")),
            "a directory first and a symlink later": (d("usr/share/thing"), s("usr/share/thing", "other")),
            "a symlink first and a directory later": (s("usr/share/thing", "other"), d("usr/share/thing")),
        }.items():
            with self.subTest(label):
                self.setUp_again()
                self.packages["git"] = ([d("usr/share"), first], ("musl", "so:libz.so.1"), ())
                self.packages["musl"] = ([d("usr/share"), later], (), ("so:libc.musl-aarch64.so.1=1",))
                self.assert_assembly_failure("usr/share/thing")

    def test_assembly_with_the_same_non_directory_path_in_two_packages_keeps_the_later_one(self):
        self.packages["git"] = ([d("usr/share"), f("usr/share/same", b"from git")], ("musl", "so:libz.so.1"), ())
        self.packages["musl"] = ([d("usr/share"), s("usr/share/same", "elsewhere")], (), ("so:libc.musl-aarch64.so.1=1",))
        self.run_ok()
        self.assertEqual(self.tree()["usr/share/same"], ("l", 0, "elsewhere"))

    def test_assembly_with_a_standard_name_that_is_not_a_real_directory_ends_with_exit_1(self):
        base = [e for e in base_minirootfs_entries()]
        outside = self.make_dir("outside")
        for name in ("workspace", "proc", "sys", "dev", "tmp", "root"):
            for label, bad in {"a file": f(name, b"x"), "a symlink": s(name, "usr"), "a symlink to /": s(name, "/")}.items():
                with self.subTest(name=name, kind=label):
                    self.setUp_again()
                    self.mini_entries = [e for e in base if e[0] != name + "/"] + [bad]
                    self.assert_assembly_failure(name, "not a real directory")

    def test_assembly_creates_the_standard_directories_with_exact_modes_whatever_the_umask(self):
        self.mini_entries = [e for e in base_minirootfs_entries() if e[0].rstrip("/") not in
                             ("workspace", "proc", "sys", "dev", "tmp", "root")]
        results = []
        for mask in (0o022, 0o077, 0o000):
            self.setUp_again()
            with process_umask(mask):
                self.run_ok()
            tree = self.tree()
            for name, mode in (("workspace", 0o755), ("proc", 0o755), ("sys", 0o755), ("dev", 0o755),
                               ("tmp", 0o1777), ("root", 0o700)):
                self.assertEqual(tree[name], ("d", mode, None), (name, oct(mask)))
            results.append(self.tree_snapshot())
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0], results[2])

    def test_assembly_sets_tmp_to_1777_even_when_an_archive_names_it_with_another_mode(self):
        for mode in (0o755, 0o700, 0o777, 0o1700, 0o555):
            with self.subTest(mode=oct(mode)):
                self.setUp_again()
                self.mini_entries = [e for e in base_minirootfs_entries() if e[0] != "tmp/"] + [d("tmp", mode)]
                with process_umask(0o077):
                    self.run_ok()
                self.assertEqual(self.tree()["tmp"], ("d", 0o1777, None))
        self.setUp_again()
        self.packages["busybox"] = ([d("tmp", 0o700), f("tmp/from-package", b"x")], ("so:libc.musl-aarch64.so.1",), ())
        self.run_ok()
        self.assertEqual(self.tree()["tmp"], ("d", 0o1777, None))
        self.assertIn("tmp/from-package", self.tree())

    def test_assembly_keeps_the_mode_of_an_existing_root_directory(self):
        self.mini_entries = [e for e in base_minirootfs_entries() if e[0] != "root/"] + [d("root", 0o750)]
        self.run_ok()
        self.assertEqual(self.tree()["root"], ("d", 0o750, None))

    def test_assembly_applies_directory_modes_after_the_last_member(self):
        self.packages["alpine-baselayout"] = (
            [d("opt"), d("opt/a", 0o500), d("opt/b", 0o755), d("opt/c", 0o555), d("opt/c/inner", 0o555)],
            (), ())
        self.packages["git"] = (
            [d("opt"), d("opt/a", 0o700), d("opt/b", 0o555), f("opt/c/inner/early", b"git")],
            ("musl", "so:libz.so.1"), ())
        self.packages["musl"] = (
            [d("opt"), f("opt/a/later", b"musl"), f("opt/b/later", b"musl"), f("opt/c/inner/late", b"musl")],
            (), ("so:libc.musl-aarch64.so.1=1",))
        self.mini_entries = base_minirootfs_entries() + [d("opt"), d("opt/a", 0o755)]
        self.run_ok()
        tree = self.tree()
        self.assertEqual(tree["var/empty"], ("d", 0o555, None))
        self.assertEqual(tree["opt/a"], ("d", 0o700, None), "the last member that names a directory decides")
        self.assertEqual(tree["opt/b"], ("d", 0o555, None))
        self.assertEqual(tree["opt/c"], ("d", 0o555, None))
        self.assertEqual(tree["opt/c/inner"], ("d", 0o555, None))
        for rel in ("opt/a/later", "opt/b/later", "opt/c/inner/early", "opt/c/inner/late"):
            self.assertIn(rel, tree)

    def test_assembly_with_a_read_only_directory_followed_by_a_later_archive_member_works(self):
        self.packages["git"] = (
            [d("var"), f("var/empty/note", b"later member")], ("musl", "so:libz.so.1"), ())
        self.run_ok()
        tree = self.tree()
        self.assertEqual(tree["var/empty/note"][2], b"later member")
        self.assertEqual(tree["var/empty"], ("d", 0o555, None))

    def test_assembly_uses_the_default_out_path_when_none_is_given(self):
        self.build_mirror()
        error = io.StringIO()
        with contextlib.redirect_stderr(error):
            status = BR.main(["--cache", self.cache, "--pins", self.pins])
        self.assertEqual((status, error.getvalue()), (0, ""))
        self.assertTrue(os.path.isfile(os.path.join(self.cache, "rootfs.img")))
        self.assertEqual(self.mke2fs_calls[0]["image"], os.path.join(self.cache, "rootfs.img.new"))

    def test_assembly_adds_the_pkg_names_in_the_request(self):
        self.packages["extra-tool"] = ([d("usr/bin"), f("usr/bin/extra", b"extra", 0o755)], ("lib-for-extra>=1",), ())
        self.packages["lib-for-extra"] = ([d("usr/lib"), f("usr/lib/libextra.so", b"lib")], (), ())
        order = self.log_archives()
        self.run_ok("--pkg", "extra-tool", "--pkg", "git", "--pkg", "extra-tool")
        self.assertEqual(order.count("extra-tool"), 1)
        self.assertIn("usr/lib/libextra.so", self.tree())
        self.assertEqual(order[1:], sorted(order[1:], key=lambda name: name.encode()))

    def test_assembly_with_an_unknown_or_ambiguous_package_ends_with_exit_1_and_creates_no_image(self):
        self.build_mirror()
        status, text = self.run_script("--pkg", "no-such-package")
        self.assert_clean_failure(status, text, "'no-such-package'")
        self.assert_no_image()
        self.packages = default_package_entries()
        self.build_mirror()
        self.indexes["community"] += [rec("twin", provides=["cmd:twin"]), rec("twin", provides=["cmd:twin"], version="2-r0")]
        status, text = self.run_script("--pkg", "cmd:twin")
        self.assert_clean_failure(status, text, "'cmd:twin'", "ambiguous")
        self.assert_no_image()
        self.assertFalse(os.path.lexists(os.path.join(self.cache, "rootfs")), "nothing is assembled before resolution")

    def test_assembly_with_an_apk_that_fails_verification_ends_with_exit_1_and_keeps_the_image(self):
        self.build_mirror()
        key = ("main", "nodejs-1.0-r0.apk")
        apk = self.served[key]
        self.served[key] = apk[:-4] + bytes([apk[-4] ^ 1]) + apk[-3:]
        previous = self.install_previous_image()
        status, text = self.run_script()
        self.assert_clean_failure(status, text, "nodejs-1.0-r0.apk")
        self.assertEqual(read_image(self.out), previous)
        self.assertEqual(self.mke2fs_calls, [])
        self.assertFalse(os.path.lexists(os.path.join(self.cache, "dl", "nodejs-1.0-r0.apk")))

    def test_assembly_error_text_is_one_printable_ascii_line(self):
        weird = "bad\nname\x1b[31m" + chr(233)
        for error in (OSError(weird), alpine.PinsError(weird), alpine.VerificationError(weird),
                      alpine.ExtractionError(weird), BR.ResolutionError(weird), BR.AssemblyError(weird)):
            with self.subTest(type(error).__name__):
                def run(args, error=error):
                    raise error
                with mock.patch.object(BR, "run", run):
                    status, text = self.run_script()
                self.assertEqual(status, 1)
                self.assertEqual(text.count("\n"), 1, ascii(text))
                self.assertTrue(text.startswith("build-rootfs.py: bad\\nname\\x1b[31m"), ascii(text))
                self.assertTrue(text.isascii() and text[:-1].isprintable())

    def test_assembly_does_not_hide_other_exceptions(self):
        self.build_mirror()

        def run(args):
            raise KeyError("a bug, not a build failure")

        with mock.patch.object(BR, "run", run), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(KeyError):
                BR.main(self.argv())

    def test_assembly_standard_directory_list_names_the_six_directories(self):
        self.assertEqual(
            BR.STANDARD_DIRECTORIES,
            (("workspace", 0o755), ("proc", 0o755), ("sys", 0o755), ("dev", 0o755), ("tmp", 0o1777), ("root", 0o700)),
        )


def first_component_hidden(name):
    while name.startswith("./"):
        name = name[2:]
    return name.split("/", 1)[0].startswith(".")


class AssemblyIdempotencePropertyTests(AssemblyTestCase):
    """Property 15: Rootfs-assembly idempotence (requirement 16 criterion 10).

    **Validates: Requirements 16.10**

    Each case is a synthetic minirootfs, a set of verified packages and
    --store/--extra sources. The build runs twice against the same mocked
    inputs, and once more into a fresh Cache_Dir; the trees are identical in
    relative paths, types, mode bits, symlink targets and bytes.
    """

    SEED = 0x9115_000F
    CASES = 50
    DIRS = ("usr", "usr/bin", "etc", "var", "var/lib", "opt", "lib")
    FILE_MODES = (0o644, 0o755, 0o600, 0o444)
    DIR_MODES = (0o755, 0o755, 0o555, 0o750, 0o700)
    LINK_TARGETS = ("x", "../y", "/abs/z", "n1", ".")

    @classmethod
    def _case(cls, rng):
        return {
            "seed": rng.getrandbits(32),
            "extra_packages": rng.randrange(0, 4),
            "store": rng.random() < 0.6,
            "extras": rng.randrange(0, 3),
            "umask": rng.choice([0o022, 0o077, 0o002]),
            "stale": rng.random() < 0.4,
        }

    @classmethod
    def _entries(cls, rng, count):
        """Random tar entries: directories for every parent, then files and symlinks below them."""
        entries = []
        for _ in range(count):
            parent = rng.choice(cls.DIRS)
            chain = parent.split("/")
            for depth in range(1, len(chain) + 1):
                entries.append(d("/".join(chain[:depth]), rng.choice(cls.DIR_MODES)))
            name = f"{parent}/n{rng.randrange(6)}"
            if rng.random() < 0.7:
                body = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 60)))
                entries.append(f(name, body, rng.choice(cls.FILE_MODES)))
            else:
                entries.append(s(name, rng.choice(cls.LINK_TARGETS)))
        return entries

    def _overlay_source(self, rng, base, as_file):
        """A host file or tree below `base`; returns its path. Directories are made read-only last."""
        if as_file:
            return write_file(base, bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 50))), rng.choice(self.FILE_MODES))
        os.makedirs(base)
        read_only = []
        for index in range(rng.randrange(1, 6)):
            parts = [f"d{rng.randrange(3)}" for _ in range(rng.randrange(0, 3))]
            directory = os.path.join(base, *parts)
            os.makedirs(directory, exist_ok=True)
            leaf = os.path.join(directory, f"file{index}")
            write_file(leaf, bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 50))), rng.choice(self.FILE_MODES))
            if rng.random() < 0.3:
                os.symlink(f"file{index}", os.path.join(directory, f"link{index}"))
            if rng.random() < 0.2:
                os.link(leaf, os.path.join(directory, f"hard{index}"))
            if rng.random() < 0.2:
                read_only.append(directory)
        for directory in sorted(read_only, key=len, reverse=True):
            os.chmod(directory, 0o555)
        return base

    def _prepare(self, case, index):
        rng = random.Random(case["seed"])
        self.setUp_again()
        self.cache = self.path(f"cache-{index}")
        self.out = self.path("out", f"rootfs-{index}.img")
        self.mini_entries = base_minirootfs_entries() + self._entries(rng, rng.randrange(0, 6))
        packages = default_package_entries()
        for name, (entries, deps, provides) in list(packages.items()):
            packages[name] = (list(entries) + self._entries(rng, rng.randrange(0, 5)), deps, provides)
        extra = []
        for number in range(case["extra_packages"]):
            name = f"pk{number}"
            packages[name] = (self._entries(rng, rng.randrange(1, 5)), (), ())
            extra += ["--pkg", name]
        self.packages = packages
        base = self.path(f"overlay-{index}")
        if case["store"]:
            extra += ["--store", self._overlay_source(rng, os.path.join(base, "store"), False)]
        for number in range(case["extras"]):
            as_file = rng.random() < 0.4
            source = self._overlay_source(rng, os.path.join(base, f"extra{number}"), as_file)
            extra += ["--extra", source, f"/opt/extra{number}" if not as_file else f"/etc/extra{number}.cfg"]
        return extra

    def _check(self, case):
        index = case["seed"]
        extra = self._prepare(case, index)
        with process_umask(case["umask"]):
            self.run_ok(*extra)
            first = self.tree_snapshot()
            if case["stale"]:
                write_file(os.path.join(self.cache, "rootfs", "stale"), b"stale")
            self.run_ok(*extra)
            second = self.tree_snapshot()
            self.run_ok(*extra, cache=self.path(f"fresh-{index}"), out=self.path("out", f"fresh-{index}.img"))
            third = snapshot_tree(os.path.join(self.path(f"fresh-{index}"), "rootfs"))
        self.assertGreater(len(first), 30)
        self.assertEqual(first, second)
        self.assertEqual(first, third)

    # Feature: guest-image, Property 15: Rootfs-assembly idempotence
    def test_rootfs_assembly_idempotence_property(self):
        self._for_all(self.SEED, self.CASES, self._case, self._check)

    def test_rootfs_assembly_generator_covers_the_cases(self):
        rng = random.Random(self.SEED)
        cases = [self._case(rng) for _ in range(self.CASES)]
        self.assertEqual(len(cases), 50)
        self.assertEqual({case["store"] for case in cases}, {True, False})
        self.assertEqual({case["extras"] for case in cases}, {0, 1, 2})
        self.assertEqual({case["extra_packages"] for case in cases}, {0, 1, 2, 3})
        self.assertEqual({case["umask"] for case in cases}, {0o022, 0o077, 0o002})
        self.assertEqual({case["stale"] for case in cases}, {True, False})
        self.assertEqual(len({case["seed"] for case in cases}), len(cases))


class OverlayTests(AssemblyTestCase):
    """Requirement 16 criteria 7 and 8 and requirement 10 criterion 15: the --store and --extra copies."""

    def make_source(self):
        """A host tree with files, modes, symlinks, an empty directory and a hard link."""
        src = self.make_dir("src")
        write_file(os.path.join(src, "plain.txt"), b"plain\n", 0o644)
        write_file(os.path.join(src, "run.sh"), b"#!/bin/sh\n", 0o755)
        write_file(os.path.join(src, "secret"), b"s3", 0o600)
        write_file(os.path.join(src, "setuid"), b"suid", 0o4755)
        write_file(os.path.join(src, "nested", "deep", "file.bin"), bytes(range(256)), 0o444)
        write_file(os.path.join(src, "nested", "other"), b"o", 0o664)
        write_file(os.path.join(src, "locked", "inside"), b"in", 0o444)
        os.makedirs(os.path.join(src, "empty"), mode=0o700)
        os.chmod(os.path.join(src, "empty"), 0o700)
        os.symlink("plain.txt", os.path.join(src, "link"))
        os.symlink("../plain.txt", os.path.join(src, "nested", "up"))
        os.symlink("nested/deep/../deep/file.bin", os.path.join(src, "indirect"))
        os.symlink("missing/target", os.path.join(src, "dangling"))
        os.symlink(".", os.path.join(src, "self"))
        os.symlink("nested/..", os.path.join(src, "nested", "home"))
        os.link(os.path.join(src, "plain.txt"), os.path.join(src, "hard"))
        os.chmod(os.path.join(src, "nested", "deep"), 0o750)
        os.chmod(os.path.join(src, "locked"), 0o555)
        return src

    def copied(self, src, tree_path):
        """The source tree and the copy as snapshots keyed by relative path."""
        want = {rel: (kind, mode, payload) for rel, kind, mode, payload in snapshot_tree(src)}
        tree = self.tree()
        prefix = tree_path + "/"
        got = {rel[len(prefix):]: value for rel, value in tree.items() if rel.startswith(prefix)}
        return want, got, tree

    def test_store_lands_at_the_pnpm_store_path_with_every_entry_and_mode(self):
        src = self.make_source()
        self.run_ok("--store", src)
        want, got, tree = self.copied(src, "opt/pnpm-store")
        self.assertEqual(got, want)
        self.assertEqual(tree["opt/pnpm-store"], ("d", stat.S_IMODE(os.lstat(src).st_mode), None))
        self.assertEqual(got["setuid"][1], 0o4755, "the low 12 bits are copied")
        self.assertEqual(got["locked"][1], 0o555)
        self.assertEqual(got["link"], ("l", 0, "plain.txt"))
        self.assertEqual(got["dangling"], ("l", 0, "missing/target"))
        self.assertEqual(got["empty"], ("d", 0o700, None))
        self.assertEqual(BR.STORE_GUEST_PATH, "/opt/pnpm-store")

    def test_extra_file_and_directory_land_at_their_destinations(self):
        src = self.make_source()
        one = write_file(self.path("one.conf"), b"conf\n", 0o640)
        self.run_ok("--extra", one, "/etc/new/one.conf", "--extra", src, "/opt/tools/bin")
        want, got, tree = self.copied(src, "opt/tools/bin")
        self.assertEqual(got, want)
        self.assertEqual(tree["etc/new/one.conf"], ("f", 0o640, b"conf\n"))
        self.assertEqual(tree["etc/new"], ("d", 0o755, None))
        self.assertEqual(tree["opt/tools"], ("d", 0o755, None))

    def test_overlay_is_copied_after_all_packages_and_store_before_extras(self):
        mine = write_file(self.path("shared"), b"overlay wins", 0o644)
        mine_two = write_file(self.path("shared-two"), b"the later extra wins", 0o644)
        store = self.make_dir("store")
        write_file(os.path.join(store, "f"), b"store file")
        self.run_ok("--store", store, "--extra", mine, "/etc/shared", "--extra", mine_two, "/etc/shared",
                    "--extra", mine, "/opt/pnpm-store/f")
        tree = self.tree()
        self.assertEqual(tree["etc/shared"][2], b"the later extra wins", "package content is replaced, last extra wins")
        self.assertEqual(tree["opt/pnpm-store/f"][2], b"overlay wins")

    def test_overlay_directory_may_land_in_an_existing_directory_and_sets_its_mode(self):
        src = self.make_dir("src")
        write_file(os.path.join(src, "added"), b"a")
        os.chmod(src, 0o711)
        self.run_ok("--extra", src, "/etc")
        tree = self.tree()
        self.assertEqual(tree["etc/added"][2], b"a")
        self.assertEqual(tree["etc/os-release"][2], b"NAME=synthetic\n")
        self.assertEqual(tree["etc"], ("d", 0o711, None))

    def test_overlay_copies_a_file_with_two_links_as_an_independent_file(self):
        src = self.make_dir("src")
        write_file(os.path.join(src, "one"), b"same bytes")
        os.link(os.path.join(src, "one"), os.path.join(src, "two"))
        self.assertEqual(os.lstat(os.path.join(src, "one")).st_nlink, 2)
        self.run_ok("--extra", src, "/opt/links")
        for name in ("one", "two"):
            info = os.lstat(os.path.join(self.cache, "rootfs", "opt", "links", name))
            self.assertEqual(info.st_nlink, 1)
        self.assertEqual(self.tree()["opt/links/two"][2], b"same bytes")
        self.assertNotEqual(
            os.lstat(os.path.join(self.cache, "rootfs", "opt", "links", "one")).st_ino,
            os.lstat(os.path.join(self.cache, "rootfs", "opt", "links", "two")).st_ino,
        )

    def test_overlay_symlink_that_leaves_the_source_ends_with_exit_1_and_creates_no_image(self):
        outside = write_file(self.path("outside-secret"), MARKER.encode())
        refused = {
            "absolute": "/etc/passwd",
            "absolute to the secret": outside,
            "one level up": "..",
            "up and out": "../outside-secret",
            "deep up": "a/../../outside-secret",
            "up at the root of the source": "x/../..",
        }
        for label, target in refused.items():
            with self.subTest(label):
                self.setUp_again()
                src = self.make_dir("src-" + label.replace(" ", "-"))
                write_file(os.path.join(src, "ok"), b"fine")
                os.symlink(target, os.path.join(src, "bad"))
                self.assert_assembly_failure("overlay symlink", "bad", extra=("--extra", src, "/opt/x"))
                self.assertNotIn(MARKER, ascii(self.tree_snapshot() or ""))

    def test_link_stays_inside_resolves_lexically_from_the_links_directory(self):
        for directory, target in [((), "target"), (("a",), "../b"), (("a", "b"), "../../c/d"), ((), "."),
                                  (("a",), ".."), ((), "x/.."), (("e", "f"), "../../a"), ((), "./x//y"),
                                  (("a",), "../a/../a/x")]:
            with self.subTest(directory=directory, target=target):
                self.assertTrue(BR.link_stays_inside(directory, target))
        for directory, target in [((), ".."), (("x",), "../.."), ((), "/abs"), ((), ""), ((), "a/../.."),
                                  (("a",), "../../b"), ((), "x/../../y")]:
            with self.subTest(directory=directory, target=target):
                self.assertFalse(BR.link_stays_inside(directory, target))

    def test_overlay_symlink_below_the_source_may_not_reach_a_sibling_directory(self):
        base = self.make_dir("base")
        os.makedirs(os.path.join(base, "src", "sub"))
        write_file(os.path.join(base, "sibling"), MARKER.encode())
        os.symlink("../../sibling", os.path.join(base, "src", "sub", "escape"))
        status, text = self.run_script("--extra", os.path.join(base, "src"), "/opt/x")
        self.assert_clean_failure(status, text, "overlay symlink", "sub/escape")
        self.assert_no_image()

    def test_overlay_fifo_and_socket_entries_end_with_exit_1(self):
        for kind in ("fifo", "socket"):
            with self.subTest(kind):
                self.setUp_again()
                src = self.make_dir("src-" + kind)
                write_file(os.path.join(src, "ok"), b"fine")
                if kind == "fifo":
                    os.mkfifo(os.path.join(src, "special"))
                else:
                    previous = os.getcwd()
                    os.chdir(src)
                    try:
                        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        listener.bind("special")  # a short relative name keeps within the path limit
                        self.addCleanup(listener.close)
                    finally:
                        os.chdir(previous)
                self.assertFalse(stat.S_ISREG(os.lstat(os.path.join(src, "special")).st_mode))
                previous_image = self.install_previous_image()
                status, text = self.run_script("--extra", src, "/opt/x")
                self.assert_clean_failure(status, text, "not a file, directory or symlink", "special")
                self.assertEqual(read_image(self.out), previous_image)
                self.assertEqual(self.mke2fs_calls, [])

    def test_overlay_never_follows_a_symlink_at_the_source_or_below_it(self):
        target = self.make_dir("real")
        write_file(os.path.join(target, "inside"), MARKER.encode())
        link = self.path("link-to-real")
        os.symlink(target, link)
        self.build_mirror()
        self.run_ok()
        tree = os.path.join(self.cache, "rootfs")
        with self.assertRaises(BR.AssemblyError) as caught:
            BR.copy_overlay(link, tree, "/opt/x")
        self.assertIn("cannot be opened", str(caught.exception))
        self.assertFalse(os.path.lexists(os.path.join(tree, "opt", "x")))
        with self.assertRaises(BR.AssemblyError):
            BR.copy_overlay(self.path("does-not-exist"), tree, "/opt/x")
        for dest in ("", "relative/path", "/"):
            with self.subTest(dest=dest), self.assertRaises(BR.AssemblyError):
                BR.copy_overlay(target, tree, dest)

    def test_overlay_reads_no_file_outside_the_source(self):
        base = self.make_dir("base")
        src = os.path.join(base, "src")
        write_file(os.path.join(src, "in"), b"inside")
        write_file(os.path.join(base, "outside"), MARKER.encode())
        os.symlink("../outside", os.path.join(src, "hole"))
        opened = []
        real_open = os.open

        def recording_open(path, flags, *args, **kwargs):
            opened.append(os.fspath(path))
            return real_open(path, flags, *args, **kwargs)

        self.patch_object(os, "open", recording_open)
        status, text = self.run_script("--extra", src, "/opt/x")
        self.assert_clean_failure(status, text, "overlay symlink")
        self.assertFalse([path for path in opened if path.endswith("outside")])
        self.assertNotIn(MARKER, ascii(self.tree_snapshot()))

    def test_overlay_destination_through_a_symlink_or_a_file_in_the_tree_is_refused(self):
        one = write_file(self.path("one"), b"x")
        self.mini_entries = base_minirootfs_entries() + [s("lnk", "usr"), s("abs", "/tmp"), f("plainfile", b"p")]
        for dest in ("/lnk/planted", "/abs/planted-by-test", "/plainfile/planted"):
            with self.subTest(dest=dest):
                self.setUp_again()
                self.mini_entries = base_minirootfs_entries() + [s("lnk", "usr"), s("abs", "/tmp"), f("plainfile", b"p")]
                self.assert_assembly_failure(extra=("--extra", one, dest))
                self.assertFalse(os.path.lexists(os.path.join(self.cache, "rootfs", "usr", "planted")))
                self.assertFalse(os.path.lexists("/tmp/planted-by-test"))

    def test_overlay_applies_the_extractor_rules_for_names(self):
        one = write_file(self.path("one"), b"x")
        self.assert_assembly_failure("longer than", extra=("--extra", one, "/opt/" + "b" * 256))

    def test_overlay_source_that_changes_to_a_symlink_is_not_followed(self):
        src = self.make_dir("src")
        write_file(os.path.join(src, "victim"), b"first")
        secret = write_file(self.path("secret"), MARKER.encode())
        real = BR._copy_entry
        calls = []

        def swap_then_copy(fd, info, parts, guest, root):
            calls.append(parts)
            if parts == ():
                os.unlink(os.path.join(src, "victim"))
                os.symlink(secret, os.path.join(src, "victim"))
            return real(fd, info, parts, guest, root)

        self.patch_object(BR, "_copy_entry", swap_then_copy)
        status, text = self.run_script("--extra", src, "/opt/x")
        self.assert_clean_failure(status, text, "overlay symlink")
        self.assertNotIn(MARKER, ascii(self.tree_snapshot()))


class ImageTests(AssemblyTestCase):
    """Requirement 17: the image is made by mke2fs -d from the tree, or not at all."""

    def test_build_mke2fs_argv_equals_the_required_list_and_takes_only_the_two_paths(self):
        self.assertEqual(
            BR.build_mke2fs_argv("/the/tree", "/the/image.new"),
            ["-q", "-t", "ext4", "-F", "-d", "/the/tree", "-E", "root_owner=0:0", "-L", "airlock-root", "/the/image.new"],
        )
        self.assertEqual(
            BR.build_mke2fs_argv("a b/tree", "c;d"),
            ["-q", "-t", "ext4", "-F", "-d", "a b/tree", "-E", "root_owner=0:0", "-L", "airlock-root", "c;d"],
        )
        self.assertEqual(list(inspect.signature(BR.build_mke2fs_argv).parameters), ["tree", "image"])

    def test_build_mke2fs_argv_runs_nothing(self):
        self.forbid_processes()
        with mock.patch("subprocess.run", side_effect=AssertionError("must not run")):
            BR.build_mke2fs_argv("t", "i")

    def test_run_mke2fs_starts_the_program_by_absolute_path_without_a_shell(self):
        with mock.patch("subprocess.run") as run:
            self.real_run_mke2fs("/the/tree", "/the/image.new")
        args, kwargs = run.call_args
        self.assertEqual(args[0], [BR.MKE2FS, *BR.build_mke2fs_argv("/the/tree", "/the/image.new")])
        self.assertTrue(args[0][0].startswith("/"))
        self.assertFalse(kwargs.get("shell", False))
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)

    def test_image_is_a_sparse_file_of_exactly_the_requested_size_with_mode_0644(self):
        for gigabytes in (1, 3, 64):
            with self.subTest(gigabytes=gigabytes):
                self.setUp_again()
                with process_umask(0o077):
                    self.run_ok("--size-gb", str(gigabytes))
                call = self.mke2fs_calls[0]
                self.assertEqual(call["size"], gigabytes * 1073741824)
                self.assertEqual(call["mode"], 0o644)
                self.assertLess(call["blocks"] * 512, 1_000_000, "the file is sparse")
                self.assertEqual(os.lstat(self.out).st_size, gigabytes * 1073741824)
                self.assertEqual(stat.S_IMODE(os.lstat(self.out).st_mode), 0o644)

    def test_default_size_is_3_gib(self):
        self.run_ok()
        self.assertEqual(self.mke2fs_calls[0]["size"], 3 * 1073741824)

    def test_mke2fs_status_0_renames_the_new_file_to_out(self):
        previous = self.install_previous_image()
        self.run_ok()
        self.assertNotEqual(read_image(self.out)[:17], previous[:17])
        self.assertTrue(read_image(self.out).startswith(b"ext4 image marker"))
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.out))), ["rootfs.img"])

    def test_mke2fs_with_a_non_zero_status_ends_with_exit_1_and_leaves_out_unchanged(self):
        self.mke2fs_status = 28
        self.mke2fs_stderr = b"Could not allocate block in ext2 filesystem while populating file system\n"
        for existing in (True, False):
            with self.subTest(existing=existing):
                self.setUp_again()
                previous = self.install_previous_image() if existing else None
                status, text = self.run_script()
                self.assert_clean_failure(status, text, "status 28", "Could not allocate block")
                self.assertEqual(len(self.mke2fs_calls), 1)
                self.assertFalse(os.path.lexists(self.out + ".new"))
                if existing:
                    self.assertEqual(read_image(self.out), previous)
                else:
                    self.assertFalse(os.path.lexists(self.out))

    def test_mke2fs_that_cannot_start_or_is_interrupted_leaves_no_new_file(self):
        self.build_mirror()
        for error, expected_status in ((OSError("cannot start"), 1), (KeyboardInterrupt(), None)):
            with self.subTest(type(error).__name__):
                previous = self.install_previous_image()

                def fails(tree, image, error=error):
                    raise error

                with mock.patch.object(BR, "run_mke2fs", fails):
                    if expected_status is None:
                        with self.assertRaises(KeyboardInterrupt), contextlib.redirect_stderr(io.StringIO()):
                            BR.main(self.argv())
                    else:
                        status, text = self.run_script()
                        self.assert_clean_failure(status, text, "cannot start")
                self.assertFalse(os.path.lexists(self.out + ".new"))
                self.assertEqual(read_image(self.out), previous)

    def test_out_that_is_a_symlink_is_replaced_and_never_written_through(self):
        target = write_file(self.path("out", "target.img"), b"the file the link points at")
        os.symlink(target, self.out)
        self.run_ok()
        self.assertFalse(os.path.islink(self.out))
        self.assertTrue(read_image(self.out).startswith(b"ext4 image marker"))
        self.assertEqual(read_file(target), b"the file the link points at")

    def test_out_symlink_stays_when_the_build_fails(self):
        target = write_file(self.path("out", "target.img"), b"keep")
        os.symlink(target, self.out)
        self.mke2fs_status = 1
        status, text = self.run_script()
        self.assert_clean_failure(status, text, "status 1")
        self.assertTrue(os.path.islink(self.out))
        self.assertEqual(read_file(target), b"keep")

    def test_stale_new_file_is_removed_without_following_a_symlink(self):
        victim = write_file(self.path("victim"), b"keep me")
        os.symlink(victim, self.out + ".new")
        self.run_ok()
        self.assertEqual(read_file(victim), b"keep me")
        self.assertFalse(os.path.lexists(self.out + ".new"))
        write_file(self.out + ".new", b"stale")
        self.run_ok()
        self.assertTrue(read_image(self.out).startswith(b"ext4 image marker"))

    def test_the_run_uses_no_privilege_and_no_mount_tools(self):
        self.run_ok()
        self.assertEqual(self.process_attempts, [])
        tree = ast.parse(read_file(SCRIPT_PATH).decode("utf-8"))
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)):
                body = node.body
                if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                    docstrings.add(id(body[0].value))
        strings = [
            node.value for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings
        ]
        forbidden = {"mount", "hdiutil", "diskutil", "sudo", "su", "doas", "umount"}
        for text in strings:
            self.assertNotIn(os.path.basename(text.strip()), forbidden, text)
            self.assertFalse(set(text.split()) & forbidden, text)
        names = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        self.assertFalse({"system", "popen"} & names)
        calls = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess"
        ]
        self.assertEqual([call.func.attr for call in calls], ["run"])
        for call in calls:
            self.assertNotIn("shell", [keyword.arg for keyword in call.keywords])
        self.assertEqual(os.geteuid() != 0, True, "the suite runs without privilege")

    def test_the_tree_given_to_mke2fs_is_the_finished_rootfs_tree(self):
        self.run_ok()
        call = self.mke2fs_calls[0]
        tree = {rel: value for rel, kind, mode, payload in call["snapshot"] for value in [(kind, mode, payload)]}
        self.assertEqual(tree["tmp"], ("d", 0o1777, None))
        self.assertEqual(tree["var/empty"], ("d", 0o555, None))
        self.assertIn("usr/bin/node", tree)


# ===========================================================================
# 4. Register tests
# ===========================================================================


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
        names = self.all_test_names()
        self.assertEqual(len(names), len(set(names)), "test names must be unique in the module")
        self.assertTrue(SECURITY_RULES)
        source = read_file(SCRIPT_PATH).decode("utf-8")
        for entry in SECURITY_RULES:
            with self.subTest(old=entry["old"][:50]):
                self.assertEqual(set(entry), {"criteria", "rule", "tests", "file", "old", "new"})
                self.assertEqual(entry["file"], "image/build-rootfs.py")
                self.assertEqual(source.count(entry["old"]), 1, "old text must occur once")
                self.assertNotEqual(entry["old"], entry["new"])
                compile(source.replace(entry["old"], entry["new"]), "build-rootfs.py", "exec")
                self.assertTrue(entry["tests"])
                for test_name in entry["tests"]:
                    holders = [name for name in names if test_name in name]
                    self.assertEqual(holders, [test_name], test_name)

    def test_security_rules_register_covers_the_required_criteria(self):
        covered = {entry["criteria"] for entry in SECURITY_RULES}
        self.assertTrue({"14.10", "15.4", "16.3", "16.5", "17.4"} <= covered, covered)


# ===========================================================================
# 5. SECURITY_RULES (the Security_Rule_Register of this module)
# ===========================================================================
#
# One entry per mutation, in the format of test_alpine.py: "file" is relative to
# the repository root, "old" occurs exactly once in that file, and "tests" are
# bare test-method names, each unique in this module and not contained in another
# method name; at least one must fail on the mutated copy.

SECURITY_RULES = [
    # Requirement 14 criterion 10: a minirootfs with a wrong digest is refused.
    {
        "criteria": "14.10",
        "rule": "the digest of the minirootfs is compared with the pin",
        "tests": [
            "test_minirootfs_with_a_wrong_digest_is_removed_ends_with_exit_1_and_creates_no_image",
            "test_minirootfs_tamper_property",
        ],
        "file": "image/build-rootfs.py",
        "old": "    if digest != expected_sha256:\n",
        "new": "    if False:\n",
    },
    {
        "criteria": "14.10",
        "rule": "the digest is computed from the bytes that are extracted",
        "tests": ["test_minirootfs_tamper_property"],
        "file": "image/build-rootfs.py",
        "old": "    digest = hashlib.sha256(data).hexdigest()\n",
        "new": "    digest = hashlib.sha256(data[:-1]).hexdigest()\n",
    },
    # Requirement 15 criterion 4: the total order of choice and the ambiguity error.
    {
        "criteria": "15.4",
        "rule": "main is chosen before community",
        "tests": ["test_resolve_prefers_main_over_community"],
        "file": "image/build-rootfs.py",
        "old": "key=lambda item: (item[0], 0 if",
        "new": "key=lambda item: (-item[0], 0 if",
    },
    {
        "criteria": "15.4",
        "rule": "a record named like the token is chosen before a provider",
        "tests": ["test_resolve_prefers_the_record_named_like_the_token_over_a_provider"],
        "file": "image/build-rootfs.py",
        "old": "0 if item[1].P == token else 1",
        "new": "0",
    },
    {
        "criteria": "15.4",
        "rule": "the larger provider priority is chosen",
        "tests": ["test_resolve_prefers_the_larger_provider_priority"],
        "file": "image/build-rootfs.py",
        "old": "-item[1].k, item[1].P.encode",
        "new": "item[1].k, item[1].P.encode",
    },
    {
        "criteria": "15.4",
        "rule": "the smaller name in byte order is chosen",
        "tests": ["test_resolve_breaks_a_tie_by_the_smaller_name_in_byte_order"],
        "file": "image/build-rootfs.py",
        "old": "-item[1].k, item[1].P.encode(\"utf-8\")),",
        "new": "-item[1].k, -len(item[1].P)),",
    },
    {
        "criteria": "15.4",
        "rule": "two records with the same name in one repository are ambiguous",
        "tests": ["test_resolve_with_two_records_of_the_same_name_in_one_repository_is_ambiguous"],
        "file": "image/build-rootfs.py",
        "old": "    if len(ordered) > 1 and (ordered[0][0], ordered[0][1].P) == (ordered[1][0], ordered[1][1].P):\n",
        "new": "    if False:\n",
    },
    # Requirement 16 criterion 1: a symlink at the Rootfs_Tree path is never removed.
    {
        "criteria": "16.1",
        "rule": "a symlink at Cache_Dir/rootfs ends the run and nothing is removed",
        "tests": ["test_assembly_with_a_symlink_at_the_rootfs_path_ends_with_exit_1_and_removes_nothing"],
        "file": "image/build-rootfs.py",
        "old": "    if os.path.islink(tree):\n",
        "new": "    if False:\n",
    },
    # Requirement 16 criterion 3: only data members, none that begin with a dot, and nothing is executed.
    {
        "criteria": "16.3",
        "rule": "dot-prefixed members are skipped",
        "tests": ["test_assembly_runs_no_extracted_script_and_skips_dot_prefixed_members"],
        "file": "image/build-rootfs.py",
        "old": "        if not first_component_is_hidden(member.name):\n",
        "new": "        if True:\n",
    },
    {
        "criteria": "16.3",
        "rule": "a name that begins with a dot is recognised",
        "tests": ["test_first_component_is_hidden_looks_at_the_first_component_after_dot_slash"],
        "file": "image/build-rootfs.py",
        "old": '    return name.split("/", 1)[0].startswith(".")\n',
        "new": '    return name.split("/", 1)[0].startswith("..")\n',
    },
    {
        "criteria": "16.3",
        "rule": "the leading ./ is removed before the first component is read",
        "tests": ["test_first_component_is_hidden_looks_at_the_first_component_after_dot_slash"],
        "file": "image/build-rootfs.py",
        "old": '    while name.startswith("./"):\n        name = name[2:]\n    return name.split',
        "new": "    return name.split",
    },
    # Requirement 16 criterion 5: the standard directories, tmp exactly 1777, a non-directory refused.
    {
        "criteria": "16.5",
        "rule": "a standard name that is not a real directory ends the run",
        "tests": ["test_assembly_with_a_standard_name_that_is_not_a_real_directory_ends_with_exit_1"],
        "file": "image/build-rootfs.py",
        "old": "        if not stat.S_ISDIR(info.st_mode):\n            raise AssemblyError(f\"{name} in the root",
        "new": "        if False:\n            raise AssemblyError(f\"{name} in the root",
    },
    {
        "criteria": "16.5",
        "rule": "tmp is set to exactly 1777 after the recorded modes",
        "tests": ["test_assembly_sets_tmp_to_1777_even_when_an_archive_names_it_with_another_mode"],
        "file": "image/build-rootfs.py",
        "old": '    os.chmod(os.path.join(tree, "tmp"), 0o1777)  # exact, whatever the umask or an archive says\n',
        "new": "",
    },
    {
        "criteria": "16.5",
        "rule": "a created standard directory gets its exact mode whatever the umask",
        "tests": ["test_assembly_creates_the_standard_directories_with_exact_modes_whatever_the_umask"],
        "file": "image/build-rootfs.py",
        "old": "            os.chmod(path, mode)  # exact, whatever the umask\n",
        "new": "            pass\n",
    },
    {
        "criteria": "16.5",
        "rule": "root is created with mode 0700",
        "tests": ["test_assembly_creates_the_standard_directories_with_exact_modes_whatever_the_umask"],
        "file": "image/build-rootfs.py",
        "old": '    ("root", 0o700),\n',
        "new": '    ("root", 0o755),\n',
    },
    # Requirement 17 criterion 4: a failed mke2fs leaves no .new file and an existing image alone.
    {
        "criteria": "17.4",
        "rule": "a non-zero mke2fs status ends the run",
        "tests": ["test_mke2fs_with_a_non_zero_status_ends_with_exit_1_and_leaves_out_unchanged"],
        "file": "image/build-rootfs.py",
        "old": "        if done.returncode != 0:\n",
        "new": "        if False:\n",
    },
    {
        "criteria": "17.4",
        "rule": "the new file is removed when the build fails",
        "tests": ["test_mke2fs_with_a_non_zero_status_ends_with_exit_1_and_leaves_out_unchanged"],
        "file": "image/build-rootfs.py",
        "old": "        alpine.remove_tree(new)\n        raise\n",
        "new": "        raise\n",
    },
    {
        "criteria": "17.4",
        "rule": "the image is renamed only after mke2fs succeeded",
        "tests": ["test_mke2fs_with_a_non_zero_status_ends_with_exit_1_and_leaves_out_unchanged"],
        "file": "image/build-rootfs.py",
        "old": "        done = run_mke2fs(tree, new)\n",
        "new": "        done = run_mke2fs(tree, new)\n        os.replace(new, out)\n        return\n",
    },
]
