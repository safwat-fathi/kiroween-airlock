"""Offline tests for image/fetch-kernel.py (guest-image spec, tasks 10.2, 10.3, 10.4, 10.6 and 10.7).

The file has these sections:

  1. Harness, copied from image/test_alpine.py and never imported (design
     decision DD-5). fetch-kernel.py has a hyphen in its name, so it is loaded
     with importlib (DD-2).
  2. Builders: a Zboot_Image wrapper, tar members, a synthetic Apk_File and a
     synthetic linux-virt package.
  3. Tests: zboot unwrap, the Zboot round-trip and truncation properties, the
     fetch flow with `alpine` patched to serve a verified package, the
     idempotence property, and the check of the SECURITY_RULES register.
  4. SECURITY_RULES, the Security_Rule_Register of this module.

No test makes a network access or starts curl or openssl: `alpine.load_index`
and `alpine.download` are replaced, so the verified index and the package bytes
come from this file. The package still goes through the real
alpine.fetch_verified() and alpine.verify_apk().
"""

import base64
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
import string
import struct
import subprocess
import sys
import tarfile
import tempfile
import textwrap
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
# 2. Builders
# ===========================================================================

SCRIPT_PATH = os.path.join(_HERE, "fetch-kernel.py")


def load_script(name, path):
    """Load a script whose file name is not a Python identifier (design decision DD-2)."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FK = load_script("fetch_kernel_under_test", SCRIPT_PATH)

MODULES = (
    "netfs", "9pnet", "9pnet_fd", "9p", "vsock", "vmw_vsock_virtio_transport_common",
    "vmw_vsock_virtio_transport", "crc16", "mbcache", "jbd2", "ext4", "virtio_blk",
)
MODULE_DIRS = {
    "netfs": "kernel/fs/netfs", "9pnet": "kernel/net/9p", "9pnet_fd": "kernel/net/9p",
    "9p": "kernel/fs/9p", "vsock": "kernel/net/vmw_vsock",
    "vmw_vsock_virtio_transport_common": "kernel/net/vmw_vsock",
    "vmw_vsock_virtio_transport": "kernel/net/vmw_vsock", "crc16": "kernel/lib",
    "mbcache": "kernel/fs", "jbd2": "kernel/fs/jbd2", "ext4": "kernel/fs/ext4",
    "virtio_blk": "kernel/drivers/block",
}
RELEASE = "6.18.66-0-virt"
VERSION = "6.18.66-r0"
ARM_MARK = b"ARM\x64"
MARKER = "marker-5e2a71"  # in synthetic file content; must never appear in an error message


def make_image(rng=None, size=2048):
    """A synthetic raw arm64 Image: at least 64 bytes with `ARM\\x64` at offsets 56 to 59."""
    if rng is None:
        body = bytes((index * 7 + 3) % 251 for index in range(size))
    else:
        body = bytes(rng.getrandbits(8) for _ in range(size))
    return body[:56] + ARM_MARK + body[60:]


def make_zboot(
    payload,
    *,
    compression=b"gzip",
    offset=64,
    size=None,
    trailing=b"",
    stream=None,
    magic=b"MZ",
    zimg=b"zimg",
    level=9,
    filler=b"\0",
):
    """Wrap `payload` as an EFI zboot image (the Test_Suite's wrapper, requirement 12 criterion 8).

    Keywords break one field at a time: `compression` (the type text, NUL padded
    to 32 bytes unless it fills them), `offset` and `size` (the header values;
    `size` defaults to the length of the stream), `stream` (the payload bytes
    instead of the gzip of `payload`), `magic`, `zimg`, and `trailing` (bytes
    after the payload). Bytes between the header and the payload are `filler`.
    """
    if stream is None:
        stream = gzip.compress(payload, compresslevel=level, mtime=0)
    header = bytearray(64)
    header[0:2] = magic
    header[4:8] = zimg
    header[8:12] = struct.pack("<I", offset)
    header[12:16] = struct.pack("<I", len(stream) if size is None else size)
    header[24:24 + len(compression)] = compression[:32]
    padding = filler * max(0, offset - 64)
    return bytes(header) + padding + stream + trailing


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
    blocks = [entry if isinstance(entry, bytes) else tar_entry(*entry) for entry in entries]
    return b"".join(blocks) + (b"\0" * 1024 if end_blocks else b"")


def gz(data):
    return gzip.compress(data, mtime=0)


def control_checksum(control_stream):
    return "Q1" + base64.b64encode(hashlib.sha1(control_stream).digest()).decode("ascii")


def make_apk(name, version, data_tar):
    """A synthetic Apk_File whose data stream is `data_tar`, and its Index_Record.

    Returns (apk bytes, record). The control checksum and the datahash are
    computed from the bytes written, so the file verifies.
    """
    data_stream = gz(data_tar)
    pkginfo = (
        f"pkgname = {name}\npkgver = {version}\npkgdesc = synthetic {MARKER}\n"
        f"datahash = {hashlib.sha256(data_stream).hexdigest()}\n"
    ).encode("ascii")
    control_stream = gz(make_tar([(".PKGINFO", pkginfo)], end_blocks=False))
    signature_stream = gz(make_tar([(".SIGN.RSA.synthetic.rsa.pub", b"\x01" * 256)], end_blocks=False))
    record = alpine.IndexRecord(
        P=name, V=version, A="aarch64", C=control_checksum(control_stream), S=len(data_stream)
    )
    return signature_stream + control_stream + data_stream, record


def kernel_members(
    *,
    release=RELEASE,
    image=None,
    zboot=None,
    omit=(),
    duplicate=(),
    symlink_modules=(),
    extra_virt_dirs=(),
    extra_boot=(),
    no_kernel=False,
    extra=(),
    module_dirs=None,
    file_mode=0o644,
    dir_mode=0o755,
    prefix="",
    kernel_name="vmlinuz-virt",
):
    """The members of a synthetic linux-virt data tar, as arguments for tar_entry().

    Besides the twelve modules the tar holds what the real package holds: a
    config, System.map, a dtbs-virt directory, usr files, and the symlink member
    `lib/modules/<release>/vmlinuz` with the absolute target `/boot/<kernel_name>`.
    Keywords break or vary one thing: `omit` and `duplicate` name modules,
    `symlink_modules` makes a module a symlink member, `extra_virt_dirs` adds
    more `*-virt` directories, `extra_boot` adds more `boot/vmlinuz*` files,
    `no_kernel` drops the kernel file, `extra` appends members, `module_dirs`
    places each module, `file_mode` and `dir_mode` set the recorded modes and
    `prefix` is put before every member name.
    """
    if image is None:
        image = make_image()
    if zboot is None:
        zboot = make_zboot(image)
    places = dict(MODULE_DIRS if module_dirs is None else module_dirs)
    lib = f"lib/modules/{release}"

    def directory(name):
        return (name, b"", tarfile.DIRTYPE, "", dir_mode)

    def regular(name, data):
        return (name, data, tarfile.REGTYPE, "", file_mode)

    members = [
        directory("boot/"),
        directory("boot/dtbs-virt/"),
        regular("boot/dtbs-virt/board.dtb", b"dtb " + MARKER.encode()),
        regular(f"boot/config-{release}", b"CONFIG_9P_FS=m\n"),
        regular(f"boot/System.map-{release}", b"0000 T start\n"),
        directory("lib/"),
        directory("lib/modules/"),
        directory(f"{lib}/"),
        (f"{lib}/vmlinuz", b"", tarfile.SYMTYPE, f"/boot/{kernel_name}", 0o777),
        regular(f"{lib}/modules.dep", b"kernel/fs/ext4/ext4.ko.gz: kernel/fs/jbd2/jbd2.ko.gz\n"),
        directory("usr/"),
        directory("usr/share/"),
        regular("usr/share/doc-linux-virt", b"docs\n"),
    ]
    if not no_kernel:
        members.insert(3, regular(f"boot/{kernel_name}", zboot))
    for extra_name in extra_boot:
        members.append(regular(f"boot/{extra_name}", zboot))
    for module in MODULES:
        if module in omit:
            continue
        path = f"{lib}/{places[module]}/{module}.ko.gz"
        if module in symlink_modules:
            members.append((path, b"", tarfile.SYMTYPE, "../elsewhere.ko.gz", 0o777))
        else:
            members.append(regular(path, b"module " + module.encode()))
        if module in duplicate:
            members.append(regular(f"{lib}/other/{module}.ko.gz", b"copy"))
    for other in extra_virt_dirs:
        members.append(directory(f"lib/modules/{other}/"))
    members.extend(extra)
    if prefix:
        members = [(prefix + member[0],) + tuple(member[1:]) for member in members]
    return members


def kernel_apk(**options):
    """(apk bytes, record) of a synthetic linux-virt package."""
    version = options.pop("version", VERSION)
    return make_apk("linux-virt", version, make_tar(kernel_members(**options), end_blocks=False))


PINS_TEXT = (
    "ALPINE_BRANCH=v3.99\n"
    "MINIROOTFS=alpine-minirootfs-3.99.7-aarch64.tar.gz\n"
    "MINIROOTFS_SHA256=" + hashlib.sha256(b"synthetic minirootfs").hexdigest() + "\n"
    "PNPM_VERSION=9.8.7\n"
    "PNPM_SHA256=" + hashlib.sha256(b"synthetic pnpm").hexdigest() + "\n"
)
OTHER_RECORDS = (
    alpine.IndexRecord(P="linux-lts", V="6.12.1-r0", A="aarch64", C=control_checksum(b"lts")),
    alpine.IndexRecord(P="linux-virt-dev", V="6.18.66-r0", A="aarch64", C=control_checksum(b"dev")),
    alpine.IndexRecord(P="musl", V="1.2.5-r10", A="aarch64", C=control_checksum(b"musl")),
)


class KernelFetchTestCase(HermeticTestCase):
    """Base class: `alpine.load_index` and `alpine.download` serve a synthetic package.

    Attributes after setUp: cache (Cache_Dir, not created yet), pins (a PINS
    file), served (file name -> bytes that the fake download returns),
    records (what the verified index holds), downloads (the calls made).
    """

    def setUp(self):
        super().setUp()
        self.forbid_processes()  # neither curl nor openssl may start
        self.cache = self.path("cache")
        self.pins = write_file(self.path("PINS"), PINS_TEXT.encode("ascii"))
        self.served = {}
        self.records = list(OTHER_RECORDS)
        self.downloads = []
        self.index_calls = []
        self.patch_object(alpine, "load_index", self._load_index)
        self.patch_object(alpine, "download", self._download)

    def _load_index(self, cache_dir, branch, repository, key_dir=None):
        self.index_calls.append((cache_dir, branch, repository))
        return list(self.records)

    def _download(self, cache_dir, branch, repository, file_name, *, cache_name=None):
        self.downloads.append((cache_dir, branch, repository, file_name))
        data = self.served[file_name]
        part = os.path.join(cache_dir, "dl", (cache_name or file_name) + ".part")
        write_file(part, data)
        return data

    def serve(self, apk_and_record, add_record=True):
        apk, record = apk_and_record
        self.served[f"{record.P}-{record.V}.apk"] = apk
        if add_record:
            self.records.append(record)
        return record

    def run_script(self, *extra, cache=None, pins=None):
        """Run FK.main with stderr captured; return (status, stderr text)."""
        argv = ["--cache", self.cache if cache is None else cache, "--pins", pins or self.pins]
        error = io.StringIO()
        with contextlib.redirect_stderr(error):
            status = FK.main(argv + list(extra))
        return status, error.getvalue()

    def assert_clean_failure(self, status, text):
        self.assertEqual(status, 1, text)
        lines = text.splitlines()
        self.assertEqual(len(lines), 1, text)
        self.assertTrue(lines[0].startswith("fetch-kernel.py: "), text)
        self.assertNotIn("Traceback", text)
        self.assertTrue(text.isascii() and text.replace("\n", "").isprintable(), ascii(text))
        self.assertNotIn(MARKER, text)

    def outputs(self):
        """What the last successful run left: the kroot tree and the Image bytes (or None)."""
        kroot = os.path.join(self.cache, "kroot")
        image = os.path.join(self.cache, "Image")
        return (
            snapshot_tree(kroot) if os.path.isdir(kroot) else None,
            read_file(image) if os.path.isfile(image) else None,
        )

    def cache_names(self):
        return sorted(os.listdir(self.cache)) if os.path.isdir(self.cache) else None

    def assert_no_leftovers(self):
        names = self.cache_names() or []
        for name in names:
            self.assertFalse(name.endswith((".new", ".old", ".part")), names)
        dl = os.path.join(self.cache, "dl")
        if os.path.isdir(dl):
            self.assertEqual([n for n in os.listdir(dl) if n.endswith(".part")], [])


# ===========================================================================
# 3. Tests
# ===========================================================================


class ZbootTestCase(HermeticTestCase):
    def setUp(self):
        super().setUp()
        self.forbid_processes()  # unwrapping is pure Python

    def assert_refused(self, data, *expect):
        """unwrap_zboot raises ZbootError whose text holds every string in `expect`."""
        with self.assertRaises(FK.ZbootError) as caught:
            FK.unwrap_zboot(data)
        text = str(caught.exception)
        self.assertTrue(text.isascii() and text.isprintable(), ascii(text))
        for part in expect:
            self.assertIn(part, text)
        return text


class ZbootUnwrapTests(ZbootTestCase):
    """Requirement 12 criteria 1 to 7."""

    def test_zboot_valid_wrapped_payload_unwraps_to_the_payload(self):
        image = make_image()
        self.assertEqual(FK.unwrap_zboot(make_zboot(image)), image)

    def test_zboot_bytes_after_the_payload_are_ignored(self):
        image = make_image()
        for trailing in (b"\0", b"x" * 100, os.urandom(4096), b"\x1f\x8b\x08\x00" + b"\0" * 20):
            with self.subTest(trailing=trailing[:6]):
                self.assertEqual(FK.unwrap_zboot(make_zboot(image, trailing=trailing)), image)

    def test_zboot_payload_may_start_after_the_header(self):
        image = make_image()
        for offset in (65, 100, 512, 4096):
            with self.subTest(offset=offset):
                self.assertEqual(FK.unwrap_zboot(make_zboot(image, offset=offset, filler=b"\xaa")), image)

    def test_zboot_header_fields_are_read_little_endian_from_their_offsets(self):
        image = make_image()
        wrapped = make_zboot(image, offset=96, filler=b"\x55")
        self.assertEqual(wrapped[8:12], struct.pack("<I", 96))
        self.assertEqual(struct.unpack_from("<I", wrapped, 12)[0], len(wrapped) - 96)
        self.assertEqual(wrapped[24:28], b"gzip")
        # Bytes the header does not use (2-3, 16-23, 56-63) do not matter.
        changed = bytearray(wrapped)
        for position in (2, 3, 16, 17, 23, 56, 63):
            changed[position] ^= 0xFF
        self.assertEqual(FK.unwrap_zboot(bytes(changed)), image)
        self.assertEqual(FK.unwrap_zboot(bytearray(wrapped)), image)
        self.assertEqual(FK.unwrap_zboot(memoryview(wrapped)), image)

    def test_zboot_payload_of_exactly_64_bytes_is_accepted(self):
        image = make_image(size=64)
        self.assertEqual(len(image), 64)
        self.assertEqual(FK.unwrap_zboot(make_zboot(image)), image)

    def test_zboot_file_without_the_marks_or_shorter_than_64_bytes_is_refused(self):
        good = make_zboot(make_image())
        cases = {
            "no MZ": b"XX" + good[2:],
            "MZ lowercase": b"mz" + good[2:],
            "no zimg": good[:4] + b"zing" + good[8:],
            "zimg at the wrong place": good[:4] + b"\0\0\0\0" + good[8:],
            "empty": b"",
            "63 bytes": good[:63],
            "one byte": b"M",
            "an ELF file": b"\x7fELF" + b"\0" * 100,
            "a raw Image": make_image(),
        }
        for label, data in cases.items():
            with self.subTest(label):
                self.assert_refused(data, "not an EFI zboot image")

    def test_zboot_compression_type_other_than_gzip_is_refused_and_named(self):
        image = make_image()
        for found in (b"zstd", b"lzma", b"xz", b"lz4", b"gzipx", b"GZIP", b"gzi", b" gzip", b"gzip ", b""):
            with self.subTest(found=found):
                text = self.assert_refused(make_zboot(image, compression=found), "compression type")
                self.assertIn(ascii(found), text)
                self.assertIn("only gzip is supported", text)

    def test_zboot_compression_type_that_fills_all_32_bytes_is_not_gzip(self):
        wrapped = make_zboot(make_image(), compression=b"gzip" + b"x" * 28)
        self.assertEqual(wrapped[24:56], b"gzip" + b"x" * 28)
        self.assert_refused(wrapped, "compression type")

    def test_zboot_compression_type_ends_at_the_first_nul(self):
        image = make_image()
        wrapped = bytearray(make_zboot(image))
        wrapped[29:34] = b"tail!"  # after the NUL that ends "gzip"
        self.assertEqual(FK.unwrap_zboot(bytes(wrapped)), image)

    def test_zboot_payload_size_zero_is_refused(self):
        self.assert_refused(make_zboot(make_image(), size=0), "size is 0")

    def test_zboot_payload_offset_below_64_is_refused(self):
        for offset in (0, 1, 32, 63):
            with self.subTest(offset=offset):
                wrapped = make_zboot(make_image())
                wrapped = wrapped[:8] + struct.pack("<I", offset) + wrapped[12:]
                self.assert_refused(wrapped, "inside the 64 byte header")

    def test_zboot_payload_beyond_the_end_of_the_file_is_refused(self):
        image = make_image()
        wrapped = make_zboot(image)
        length = len(wrapped) - 64
        for label, offset, size in [
            ("one byte too long", 64, length + 1),
            ("offset past the end", len(wrapped) + 1, 1),
            ("offset at the end", len(wrapped), 1),
            ("huge size", 64, 0xFFFFFFFF),
            ("huge offset", 0xFFFFFFFF, 1),
            ("sum wraps in 32 bits", 0xFFFFFFF0, 0x20),
        ]:
            with self.subTest(label):
                data = wrapped[:8] + struct.pack("<II", offset, size) + wrapped[16:]
                self.assert_refused(data, "beyond the end")

    def test_zboot_payload_that_is_not_gzip_is_refused(self):
        for label, stream in {
            "plain bytes": make_image(),
            "damaged header": b"\x1f\x8c" + gzip.compress(make_image())[2:],
            "damaged body": (lambda g: g[:20] + bytes([g[20] ^ 0xFF]) + g[21:])(gzip.compress(os.urandom(500) + make_image())),
            "zlib framing": zlib.compress(make_image()),
        }.items():
            with self.subTest(label):
                self.assert_refused(make_zboot(b"", stream=stream), "gzip stream")

    def test_zboot_incomplete_gzip_payload_is_refused(self):
        stream = gzip.compress(make_image(size=4000), mtime=0)
        for cut in (1, 4, 8, len(stream) // 2, len(stream) - 12):
            with self.subTest(cut=cut):
                self.assert_refused(make_zboot(b"", stream=stream[:-cut]), "incomplete")

    def test_zboot_payload_with_a_byte_after_its_gzip_stream_is_refused(self):
        stream = gzip.compress(make_image(), mtime=0)
        for label, tail in {"one byte": b"\0", "text": b"junk", "second stream": gzip.compress(b"more")}.items():
            with self.subTest(label):
                self.assert_refused(make_zboot(b"", stream=stream + tail), "bytes after its gzip stream")

    def test_zboot_payload_over_the_decompress_cap_is_refused(self):
        self.patch_object(alpine, "DECOMPRESS_CAP", 4096)
        image = make_image(size=8192)
        wrapped = make_zboot(image)
        self.assertLess(len(wrapped), 4096)
        self.assert_refused(wrapped, "more than 4096 bytes")
        # The vacuity check: a payload at the cap is fine.
        small = make_image(size=4096)
        self.assertEqual(FK.unwrap_zboot(make_zboot(small)), small)

    def test_zboot_payload_without_the_arm64_mark_is_refused(self):
        image = make_image()
        cases = {
            "no mark": image[:56] + b"XXXX" + image[60:],
            "lowercase": image[:56] + b"arm\x64" + image[60:],
            "mark at 55": image[:55] + ARM_MARK + image[59:],
            "mark at 57": image[:57] + ARM_MARK + image[61:],
            "mark at 0": ARM_MARK + image[4:56] + b"\0\0\0\0" + image[60:],
            "ARM with another byte": image[:56] + b"ARM\x65" + image[60:],
            "all zero": b"\0" * 2048,
        }
        for label, payload in cases.items():
            with self.subTest(label):
                self.assert_refused(make_zboot(payload), "not an arm64 Image", "ARM\\x64")

    def test_zboot_payload_under_64_bytes_is_refused_even_with_the_mark(self):
        for size in (60, 61, 63):
            with self.subTest(size=size):
                payload = (b"\0" * 56 + ARM_MARK + b"\0" * 8)[:size]
                self.assertEqual(payload[56:60], ARM_MARK)
                self.assert_refused(make_zboot(payload), "not an arm64 Image")

    def test_zboot_non_bytes_input_is_a_type_error(self):
        for bad in ("MZ", None, 5, ["x"]):
            with self.subTest(bad=repr(bad)), self.assertRaises(TypeError):
                FK.unwrap_zboot(bad)

    def test_zboot_unwrapping_writes_no_file(self):
        before = snapshot_tree(self.root)
        FK.unwrap_zboot(make_zboot(make_image()))
        with self.assertRaises(FK.ZbootError):
            FK.unwrap_zboot(b"not a zboot image")
        self.assertEqual(snapshot_tree(self.root), before)


class ZbootRoundTripPropertyTests(ZbootTestCase):
    """Property 11: Zboot wrap/unwrap round trip (requirement 12 criterion 8).

    **Validates: Requirements 12.8**
    """

    SEED = 0x9115_000B
    CASES = 300

    @staticmethod
    def _payload(rng):
        """A payload with the ARM mark at offset 56: random, repetitive or tiny."""
        size = rng.choice([64, 65, 100, rng.randrange(64, 600), rng.randrange(600, 6000)])
        pick = rng.random()
        if pick < 0.25:
            body = bytes([rng.getrandbits(8)]) * size  # compresses to almost nothing
        elif pick < 0.5:
            unit = bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 9)))
            body = (unit * (size // len(unit) + 1))[:size]
        else:
            body = bytes(rng.getrandbits(8) for _ in range(size))
        return body[:56] + ARM_MARK + body[60:]

    @classmethod
    def _case(cls, rng):
        payload = cls._payload(rng)
        trailing = b"" if rng.random() < 0.4 else bytes(
            rng.getrandbits(8) for _ in range(rng.choice([1, 2, 63, 64, rng.randrange(1, 3000)]))
        )
        offset = 64 if rng.random() < 0.6 else rng.randrange(64, 1200)
        return payload, trailing, offset, rng.randrange(0, 10)

    def _check(self, case):
        payload, trailing, offset, level = case
        wrapped = make_zboot(payload, trailing=trailing, offset=offset, level=level,
                             filler=bytes([offset & 0xFF]))
        self.assertEqual(FK.unwrap_zboot(wrapped), payload)

    # Feature: guest-image, Property 11: Zboot wrap/unwrap round trip
    def test_zboot_wrap_unwrap_round_trip_property(self):
        self._for_all(self.SEED, self.CASES, self._case, self._check)

    def test_zboot_round_trip_generator_covers_the_cases(self):
        rng = random.Random(self.SEED)
        cases = [self._case(rng) for _ in range(self.CASES)]
        self.assertTrue(any(trailing for _, trailing, _, _ in cases))
        self.assertTrue(any(not trailing for _, trailing, _, _ in cases))
        self.assertTrue(any(len(payload) == 64 for payload, _, _, _ in cases))
        self.assertTrue(any(len(payload) > 3000 for payload, _, _, _ in cases))
        self.assertTrue(any(offset > 64 for _, _, offset, _ in cases))
        self.assertGreater(len({payload for payload, _, _, _ in cases}), self.CASES // 2)
        self.assertEqual({level for _, _, _, level in cases}, set(range(10)))
        for payload, _, _, _ in cases:
            self.assertEqual(payload[56:60], ARM_MARK)


class ZbootTruncationPropertyTests(ZbootTestCase):
    """Property 12: Zboot truncation (requirement 12 criterion 9).

    **Validates: Requirements 12.9**

    Every prefix of a wrapped payload (no bytes after it) that stops inside the
    header or the payload must fail. Each case is one prefix length.
    """

    # Feature: guest-image, Property 12: Zboot truncation
    def test_zboot_truncation_property(self):
        for payload in (make_image(size=64), make_image(), make_image(random.Random(12), size=3000)):
            wrapped = make_zboot(payload)
            self.assertGreater(len(wrapped), 64)
            self.assertEqual(FK.unwrap_zboot(wrapped), payload)  # the whole file is the control
            for length in range(len(wrapped)):
                with self.assertRaises(FK.ZbootError, msg=f"prefix of {length} of {len(wrapped)} bytes"):
                    FK.unwrap_zboot(wrapped[:length])

    def test_zboot_truncation_with_a_payload_offset_after_the_header(self):
        payload = make_image()
        wrapped = make_zboot(payload, offset=200, filler=b"\x77")
        for length in range(len(wrapped)):
            with self.assertRaises(FK.ZbootError, msg=f"prefix of {length} bytes"):
                FK.unwrap_zboot(wrapped[:length])

    def test_zboot_truncation_writes_no_file(self):
        wrapped = make_zboot(make_image())
        before = snapshot_tree(self.root)
        for length in range(0, len(wrapped), 7):
            with self.assertRaises(FK.ZbootError):
                FK.unwrap_zboot(wrapped[:length])
        self.assertEqual(snapshot_tree(self.root), before)


class KernelOptionTests(KernelFetchTestCase):
    """Requirement 1 criteria 9, 11 and 12 and requirement 14 criterion 7 for the command line."""

    def assert_option_error(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                FK.main(argv)
        self.assertEqual(caught.exception.code, 2, err.getvalue())
        self.assertIn("fetch-kernel.py:", err.getvalue())
        self.assertEqual(out.getvalue(), "")
        self.assertFalse(os.path.lexists(self.cache), "Cache_Dir was created")
        self.assertEqual((self.downloads, self.index_calls), ([], []))

    def test_option_error_gives_exit_2_and_creates_nothing(self):
        cache, pins = self.cache, self.pins
        cases = {
            "unknown option": ["--bogus"],
            "unknown option with a value": ["--bogus", "x"],
            "positional argument": ["extra"],
            "missing cache value": ["--cache"],
            "missing pins value": ["--pins"],
            "abbreviated option": ["--cac", cache],
            "short option": ["-c", cache],
            "an option in place of the cache value": ["--cache", "--pins", pins],
            "empty cache": ["--cache", ""],
            "empty pins": ["--pins", ""],
            "unknown option after good ones": ["--cache", cache, "--pins", pins, "--bogus"],
            "positional after good ones": ["--cache", cache, "extra"],
            "cache repeated without a value": ["--cache", cache, "--cache"],
        }
        for label, argv in cases.items():
            with self.subTest(label):
                self.assert_option_error(argv)

    def test_help_prints_usage_to_stdout_and_exits_0_and_creates_nothing(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                FK.main(["--cache", self.cache, "--help"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("usage: fetch-kernel.py", out.getvalue())
        self.assertIn("--cache", out.getvalue())
        self.assertIn("--pins", out.getvalue())
        self.assertEqual(err.getvalue(), "")
        self.assertFalse(os.path.lexists(self.cache))
        self.assertEqual((self.downloads, self.index_calls), ([], []))

    def test_default_cache_and_pins_come_from_the_script_path_not_the_working_directory(self):
        args = FK.build_parser().parse_args([])
        self.assertEqual(args.cache, os.path.join(_HERE, "cache"))
        self.assertEqual(args.pins, os.path.join(_HERE, "pins", "PINS"))
        previous = os.getcwd()
        os.chdir(self.tmp)
        try:
            args = FK.build_parser().parse_args([])
        finally:
            os.chdir(previous)
        self.assertEqual(args.cache, os.path.join(_HERE, "cache"))
        self.assertEqual(args.pins, os.path.join(_HERE, "pins", "PINS"))

    def test_options_reach_the_run_unchanged(self):
        calls = []
        self.patch_object(FK, "run", lambda cache, pins: calls.append((cache, pins)))
        self.assertEqual(FK.main(["--pins", "p file", "--cache", "c dir"]), 0)
        self.assertEqual(calls, [("c dir", "p file")])


class KernelProgramTests(HermeticTestCase):
    """The script run as a program: one process each (the status and stderr reach the caller)."""

    def run_program(self, *argv):
        return run_tool([sys.executable, "-B", SCRIPT_PATH, *argv], cwd=self.tmp, timeout=60)

    def test_program_with_an_unknown_option_exits_2_and_writes_nothing(self):
        done = self.run_program("--bogus")
        self.assertEqual(done.returncode, 2)
        self.assertIn(b"fetch-kernel.py: error:", done.stderr)
        self.assertEqual(done.stdout, b"")
        self.assertEqual(os.listdir(self.tmp), [])

    def test_program_help_exits_0(self):
        done = self.run_program("--help")
        self.assertEqual(done.returncode, 0)
        self.assertIn(b"usage: fetch-kernel.py", done.stdout)
        self.assertEqual(done.stderr, b"")
        self.assertEqual(os.listdir(self.tmp), [])

    def test_program_with_a_bad_pins_file_exits_1_with_one_line_and_creates_no_cache(self):
        pins = write_file(self.path("bad-pins"), b"ALPINE_BRANCH=v3.99\n")
        cache = self.path("cache-bad-pins")
        done = self.run_program("--cache", cache, "--pins", pins)
        self.assertEqual(done.returncode, 1, done.stderr)
        lines = done.stderr.decode().splitlines()
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith("fetch-kernel.py: "), lines)
        self.assertNotIn(b"Traceback", done.stderr)
        self.assertEqual(done.stdout, b"")
        self.assertFalse(os.path.lexists(cache))

    def test_program_with_a_missing_pins_file_exits_1_with_one_line(self):
        cache = self.path("cache-no-pins")
        done = self.run_program("--cache", cache, "--pins", self.path("nowhere", "PINS"))
        self.assertEqual(done.returncode, 1, done.stderr)
        lines = done.stderr.decode().splitlines()
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith("fetch-kernel.py: "), lines)
        self.assertFalse(os.path.lexists(cache))


OLD_RELEASE = "6.17.2-0-virt"
OLD_VERSION = "6.17.2-r0"
OLD_IMAGE = make_image(random.Random(17), size=1500)


class Killed(BaseException):
    """Stands for a process that is killed: no `except` or `finally` clean-up may run after it."""


class FlowCase(KernelFetchTestCase):
    """Helpers for tests that run the whole fetch against the synthetic mirror."""

    def serve_kernel(self, **options):
        return self.serve(kernel_apk(**options))

    def reset(self, tag):
        """Start a sub-case: a new Cache_Dir and an empty mirror."""
        self.cache = self.path("cache-" + tag)
        self.served.clear()
        self.records[:] = OTHER_RECORDS
        self.downloads.clear()
        self.index_calls.clear()

    def fetch_ok(self, **options):
        record = self.serve_kernel(**options)
        status, text = self.run_script()
        self.assertEqual((status, text), (0, ""))
        return record

    def kroot_tree(self):
        return {
            rel: (kind, mode, payload)
            for rel, kind, mode, payload in snapshot_tree(os.path.join(self.cache, "kroot"))
        }

    def install_old_outputs(self):
        """Run a good fetch of an older kernel; return the outputs it left."""
        self.fetch_ok(release=OLD_RELEASE, image=OLD_IMAGE, version=OLD_VERSION)
        before = self.outputs()
        self.assertIsNotNone(before[0])
        self.assertEqual(before[1], OLD_IMAGE)
        self.records = list(OTHER_RECORDS)
        self.served.clear()
        return before

    def assert_failed_and_unchanged(self, before, status, text, *expect):
        self.assert_clean_failure(status, text)
        for part in expect:
            self.assertIn(part, text)
        self.assertEqual(self.outputs(), before)
        self.assert_no_leftovers()

    def assert_matching_outputs(self, image, version):
        """kroot is complete, VERSION is `version`, and Image equals the unwrapped kernel."""
        tree = self.kroot_tree()
        self.assertEqual(tree["VERSION"], ("f", 0o644, (version + "\n").encode("ascii")))
        kernels = [rel for rel in tree if re.fullmatch(r"boot/vmlinuz[^/]*", rel)]
        self.assertEqual(len(kernels), 1, kernels)
        unwrapped = FK.unwrap_zboot(tree[kernels[0]][2])
        self.assertEqual(unwrapped, image)
        self.assertEqual(read_file(os.path.join(self.cache, "Image")), image)
        self.assert_no_leftovers()

    def swap_events(self):
        """Record rename, replace and remove calls for the Cache_Dir paths, calling the real ones."""
        events = []
        real_rename, real_replace, real_remove = os.rename, os.replace, alpine.remove_tree
        cache = self.cache

        def short(path):
            path = os.fspath(path)
            return os.path.relpath(path, cache) if path.startswith(cache + os.sep) else None

        def rename(src, dst, *args, **kwargs):
            if short(src) is not None:
                events.append(("rename", short(src), short(dst)))
            return real_rename(src, dst, *args, **kwargs)

        def replace(src, dst, *args, **kwargs):
            if short(src) is not None:
                events.append(("replace", short(src), short(dst)))
            return real_replace(src, dst, *args, **kwargs)

        def remove(path, *args, **kwargs):
            if short(path) is not None:
                events.append(("remove", short(path)))
            return real_remove(path, *args, **kwargs)

        self.patch_object(os, "rename", rename)
        self.patch_object(os, "replace", replace)
        self.patch_object(alpine, "remove_tree", remove)
        return events

    @contextlib.contextmanager
    def killed_before_swap_step(self, step):
        """Run as a process that dies just before swap step `step` (1 to 4) and does nothing more.

        Step 1 renames kroot to kroot.old, 2 renames kroot.new to kroot, 3 renames
        Image.new to Image, and 4 removes kroot.old. After the kill every call
        that changes the Cache_Dir fails too, so the clean-up of a failing run
        cannot repair the state (a real kill runs no clean-up).
        """
        state = {"step": 0, "dead": False}
        real_rename, real_replace, real_remove = os.rename, os.replace, alpine.remove_tree

        def reach(this_step):
            if state["dead"]:
                raise Killed()
            state["step"] = this_step
            if this_step == step:
                state["dead"] = True
                raise Killed()

        def rename(src, dst, *args, **kwargs):
            name = os.path.basename(os.fspath(src))
            if state["dead"]:
                raise Killed()
            if name == "kroot":
                reach(1)
            elif name == "kroot.new":
                reach(2)
            return real_rename(src, dst, *args, **kwargs)

        def replace(src, dst, *args, **kwargs):
            if state["dead"]:
                raise Killed()
            if os.path.basename(os.fspath(src)) == "Image.new":
                reach(3)
            return real_replace(src, dst, *args, **kwargs)

        def remove(path, *args, **kwargs):
            if state["dead"]:
                raise Killed()
            if os.path.basename(os.fspath(path)) == "kroot.old" and state["step"] >= 3:
                reach(4)
            return real_remove(path, *args, **kwargs)

        with mock.patch.object(os, "rename", rename), mock.patch.object(
            os, "replace", replace
        ), mock.patch.object(alpine, "remove_tree", remove):
            yield state


class KernelFlowTests(FlowCase):
    """Requirement 11 criteria 1 to 9, 12 and 13: the fetch against a synthetic verified package."""

    def test_kernel_fetch_positive_control_extracts_the_selected_members_and_writes_image(self):
        image = make_image()
        self.serve_kernel(image=image)
        status, text = self.run_script()
        self.assertEqual((status, text), (0, ""))
        self.assertEqual(self.index_calls, [(self.cache, "v3.99", "main")])
        self.assertEqual(
            self.downloads, [(self.cache, "v3.99", "main", f"linux-virt-{VERSION}.apk")]
        )
        lib = f"lib/modules/{RELEASE}"
        tree = self.kroot_tree()
        files = {rel for rel, (kind, _, _) in tree.items() if kind == "f"}
        modules = {f"{lib}/{MODULE_DIRS[m]}/{m}.ko.gz" for m in MODULES}
        self.assertEqual(
            files,
            modules
            | {f"boot/config-{RELEASE}", "boot/vmlinuz-virt", "VERSION", f"{lib}/modules.dep"},
        )
        links = {rel: payload for rel, (kind, _, payload) in tree.items() if kind == "l"}
        self.assertEqual(links, {f"{lib}/vmlinuz": "/boot/vmlinuz-virt"})
        for rel in tree:
            for skipped in ("System.map", "dtbs", "usr", "doc-linux"):
                self.assertNotIn(skipped, rel)
        for rel, (kind, mode, payload) in tree.items():
            if kind == "f":
                self.assertEqual(mode, 0o644, rel)
            elif kind == "d":
                self.assertEqual(mode, 0o755, rel)
        for module in MODULES:
            self.assertEqual(tree[f"{lib}/{MODULE_DIRS[module]}/{module}.ko.gz"][2], b"module " + module.encode())
        self.assertEqual(tree["boot/vmlinuz-virt"][2], make_zboot(image))
        self.assertEqual(tree["VERSION"][2], b"6.18.66-r0\n")
        self.assert_matching_outputs(image, VERSION)
        info = os.lstat(os.path.join(self.cache, "Image"))
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(self.cache, "kroot")).st_mode), 0o755)
        self.assertEqual(self.cache_names(), ["Image", "dl", "go.mod", "kroot"])
        self.assertEqual(os.listdir(os.path.join(self.cache, "dl")), [f"linux-virt-{VERSION}.apk"])
        self.assertEqual(read_file(os.path.join(self.cache, "go.mod")), b"module cache\n")

    def test_kernel_fetch_creates_the_vmlinuz_symlink_and_never_follows_it(self):
        outside = self.make_dir("outside")
        link = f"lib/modules/{RELEASE}/pointer"
        self.serve_kernel(
            extra=[
                (link, b"", tarfile.SYMTYPE, outside, 0o777),
                (f"{link}/pwned", b"written through the link"),
            ]
        )
        before = snapshot_tree(outside)
        status, text = self.run_script()
        self.assert_clean_failure(status, text)
        self.assertEqual(snapshot_tree(outside), before)
        self.assertEqual(os.listdir(outside), [])
        # The same package without the member that goes through the link succeeds and keeps the symlinks.
        self.reset("second")
        self.serve_kernel(extra=[(link, b"", tarfile.SYMTYPE, outside, 0o777)])
        status, text = self.run_script()
        self.assertEqual((status, text), (0, ""))
        tree = self.kroot_tree()
        self.assertEqual(tree[link], ("l", 0, outside))
        self.assertEqual(tree[f"lib/modules/{RELEASE}/vmlinuz"], ("l", 0, "/boot/vmlinuz-virt"))
        self.assertEqual(os.listdir(outside), [])

    def test_kernel_fetch_skips_every_member_outside_the_three_selections(self):
        unwanted = [
            ("boot/initramfs-virt", b"x"),
            ("boot/System.map-virt", b"x"),
            ("boot/dtbs-virt/extra.dtb", b"x"),
            ("boot/vmlinuz-dir/inner", b"x"),
            ("boot/config-dir/inner", b"x"),
            ("boot/", b"", tarfile.DIRTYPE),
            ("lib/firmware/fw.bin", b"x"),
            ("lib/modulesx/file", b"x"),
            ("lib/module/file", b"x"),
            ("lib/libc.so", b"x"),
            ("etc/apk/world", b"x"),
            ("usr/bin/tool", b"x"),
            ("usr/lib/modules/x.ko", b"x"),
            ("var/log/x", b"x"),
            ("root.txt", b"x"),
            # These would be refused if they were extracted, so skipping them is what lets the fetch succeed.
            ("usr/../../escape", b"x"),
            ("etc/passwd/../../../up", b"x"),
            ("/absolute/file", b"x"),
        ]
        self.serve_kernel(extra=unwanted + [("boot/config-extra", b"CONFIG_X=y\n")])
        status, text = self.run_script()
        self.assertEqual((status, text), (0, ""))
        tree = self.kroot_tree()
        self.assertIn("boot/config-extra", tree)
        kroot = os.path.join(self.cache, "kroot")
        for name, *_ in unwanted:
            if not name.endswith("/") and ".." not in name and not name.startswith("/"):
                self.assertFalse(os.path.lexists(os.path.join(kroot, name)), name)
        for top in ("etc", "usr", "var", "root.txt"):
            self.assertFalse(os.path.lexists(os.path.join(kroot, top)), top)
        self.assertEqual(
            sorted(rel for rel in tree if rel.startswith(("boot/", "lib/")) and rel.count("/") == 1),
            sorted(["boot/config-extra", f"boot/config-{RELEASE}", "boot/vmlinuz-virt", "lib/modules"]),
        )
        self.assertFalse(os.path.lexists(os.path.join(self.cache, "escape")))
        self.assertFalse(os.path.lexists(os.path.join(self.cache, "up")))

    def test_kernel_fetch_selects_members_by_normalized_path(self):
        self.serve_kernel(prefix="./")
        status, text = self.run_script()
        self.assertEqual((status, text), (0, ""))
        tree = self.kroot_tree()
        self.assertIn("boot/vmlinuz-virt", tree)
        self.assertIn(f"lib/modules/{RELEASE}/vmlinuz", tree)
        self.assertNotIn("usr", " ".join(tree))
        self.assertNotIn("dtbs", " ".join(tree))
        self.assertNotIn("System.map", " ".join(tree))

    def test_wanted_member_decides_by_the_first_two_components_only(self):
        wanted = [
            "boot/vmlinuz-virt", "boot/vmlinuz", "boot/config-6.18.66-0-virt", "boot/config",
            "./boot/vmlinuz-virt", "boot/vmlinuz-virt/", "lib/modules", "lib/modules/",
            "lib/modules/6.18.66-0-virt/kernel/fs/ext4/ext4.ko.gz", "./lib/modules/x/y",
            "lib/modules/../../escape",
        ]
        skipped = [
            "boot", "boot/", "boot/System.map-virt", "boot/dtbs-virt", "boot/dtbs-virt/a.dtb",
            "boot/initramfs", "boot/vmlinuz-dir/x", "boot/config-dir/x", "Boot/vmlinuz",
            "lib", "lib/", "lib/firmware/x", "lib/modulesx", "lib/modulesx/y", "lib/Modules/x",
            "usr/lib/modules/x", "usr/bin/x", "etc/x", "x/boot/vmlinuz-virt", "", ".", "./",
            "root/lib/modules/x", "lib//modules/x", ".//lib/modules/x", "/lib/modules/x",
        ]
        for name in wanted:
            with self.subTest(wanted=name):
                self.assertTrue(FK.wanted_member(name))
        for name in skipped:
            with self.subTest(skipped=name):
                self.assertFalse(FK.wanted_member(name))

    def test_kernel_fetch_writes_the_version_file_last_in_staging(self):
        events = []
        real_extract, real_write = alpine.extract_member, FK._write_new_file

        def extract(root, member, *args, **kwargs):
            events.append(("extract", member.name))
            return real_extract(root, member, *args, **kwargs)

        def write(path, data, mode):
            events.append(("write", os.path.relpath(path, self.cache), mode))
            return real_write(path, data, mode)

        self.patch_object(alpine, "extract_member", extract)
        self.patch_object(FK, "_write_new_file", write)
        self.fetch_ok(version="6.18.66-r7")
        kinds = [event[0] for event in events]
        # The kernel, the config, lib/modules, the release directory, its vmlinuz symlink,
        # modules.dep and the twelve modules.
        self.assertEqual(kinds.count("extract"), 18)
        writes = [event for event in events if event[0] == "write"]
        self.assertEqual(
            writes,
            [("write", "Image.new", 0o644), ("write", os.path.join("kroot.new", "VERSION"), 0o644)],
        )
        self.assertEqual(events[-1], writes[-1])
        self.assertEqual(kinds, ["extract"] * kinds.count("extract") + ["write", "write"])
        self.assertEqual(
            read_file(os.path.join(self.cache, "kroot", "VERSION")), b"6.18.66-r7\n"
        )

    def test_kernel_fetch_extracts_only_through_the_member_extractor(self):
        names = []
        real_extract = alpine.extract_member

        def extract(root, member, *args, **kwargs):
            names.append((root, member.name))
            return real_extract(root, member, *args, **kwargs)

        self.patch_object(alpine, "extract_member", extract)
        self.patch_object(tarfile.TarFile, "extract", side_effect=AssertionError("TarFile.extract"))
        self.patch_object(tarfile.TarFile, "extractall", side_effect=AssertionError("TarFile.extractall"))
        self.fetch_ok()
        self.assertTrue(names)
        self.assertEqual({root for root, _ in names}, {os.path.join(self.cache, "kroot.new")})
        self.assertNotIn("usr/", [name for _, name in names])
        self.assertTrue(all(FK.wanted_member(name) for _, name in names), names)
        self.assertIn(f"lib/modules/{RELEASE}/vmlinuz", [name for _, name in names])

    def test_kernel_fetch_swaps_in_the_order_the_requirement_gives(self):
        self.install_old_outputs()
        events = self.swap_events()
        self.fetch_ok()
        self.assertEqual(
            sorted(events[:3]),
            [("remove", "Image.new"), ("remove", "kroot.new"), ("remove", "kroot.old")],
        )
        self.assertEqual(
            events[-4:],
            [
                ("rename", "kroot", "kroot.old"),
                ("rename", "kroot.new", "kroot"),
                ("replace", "Image.new", "Image"),
                ("remove", "kroot.old"),
            ],
        )
        self.assert_matching_outputs(make_image(), VERSION)

    def test_kernel_fetch_first_run_swaps_without_an_existing_kroot(self):
        events = self.swap_events()
        self.fetch_ok()
        self.assertEqual(
            events[-3:],
            [
                ("rename", "kroot.new", "kroot"),
                ("replace", "Image.new", "Image"),
                ("remove", "kroot.old"),
            ],
        )
        self.assertNotIn(("rename", "kroot", "kroot.old"), events)

    def test_kernel_fetch_replaces_an_older_kernel_completely(self):
        before = self.install_old_outputs()
        self.assertIn(f"lib/modules/{OLD_RELEASE}/vmlinuz", {r for r, *_ in snapshot_tree(os.path.join(self.cache, "kroot"))})
        self.fetch_ok()
        after = self.kroot_tree()
        self.assertNotIn(OLD_RELEASE, " ".join(after))
        self.assertNotEqual(self.outputs(), before)
        self.assert_matching_outputs(make_image(), VERSION)

    def test_kernel_fetch_creates_the_same_modes_whatever_the_umask(self):
        self.serve_kernel()
        trees = []
        for umask in (0o022, 0o077, 0o000):
            previous = os.umask(umask)
            try:
                cache = self.path(f"cache-umask-{umask:o}")
                status, text = self.run_script(cache=cache)
            finally:
                os.umask(previous)
            self.assertEqual((status, text), (0, ""))
            image = os.path.join(cache, "Image")
            self.assertEqual(stat.S_IMODE(os.lstat(image).st_mode), 0o644)
            trees.append((snapshot_tree(os.path.join(cache, "kroot")), read_file(image)))
            self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(cache, "kroot")).st_mode), 0o755)
        self.assertEqual(trees[0], trees[1])
        self.assertEqual(trees[0], trees[2])

    def test_kernel_fetch_reads_the_branch_from_the_pins_file(self):
        write_file(self.pins, PINS_TEXT.replace("3.99", "3.77").encode("ascii"))
        self.fetch_ok()
        self.assertEqual(self.index_calls, [(self.cache, "v3.77", "main")])
        self.assertEqual(self.downloads[0][1:3], ("v3.77", "main"))

    def test_kernel_fetch_uses_a_cached_apk_and_verifies_it_again(self):
        self.fetch_ok()
        self.assertEqual(len(self.downloads), 1)
        status, text = self.run_script()
        self.assertEqual((status, text), (0, ""))
        self.assertEqual(len(self.downloads), 1, "the cached file must not be downloaded again")
        # A cached file that no longer verifies is refused and discarded.
        cached = os.path.join(self.cache, "dl", f"linux-virt-{VERSION}.apk")
        data = read_file(cached)
        write_file(cached, data[:-3] + bytes([data[-3] ^ 1]) + data[-2:])
        before = self.outputs()
        status, text = self.run_script()
        self.assert_failed_and_unchanged(before, status, text, "linux-virt-")
        self.assertFalse(os.path.lexists(cached))


class KernelRejectionTests(FlowCase):
    """Requirement 11 criteria 1, 2, 5, 7 and 10: a refused run changes nothing that matters."""

    def refuse(self, tag, serve, *expect, previous=True):
        """Run a fetch that must fail. `serve` puts the failing content on the mirror.

        With `previous`, an older kernel is installed first, and its kroot/ and
        Image must be byte-identical afterwards; without it nothing may appear.
        """
        self.reset(tag)
        before = self.install_old_outputs() if previous else self.outputs()
        self.downloads.clear()
        serve()
        status, text = self.run_script()
        self.assert_failed_and_unchanged(before, status, text, *expect)
        if not previous:
            self.assertEqual(self.cache_names(), ["dl", "go.mod"])
        return text

    def test_kernel_fetch_with_zero_or_two_linux_virt_records_ends_with_exit_1(self):
        other_arch = alpine.IndexRecord(
            P="linux-virt", V="9.9.9-r0", A="x86_64", C=control_checksum(b"x86")
        )

        def twice():
            record = self.serve_kernel()
            self.records.append(record)

        cases = [
            ("none", lambda: None, "found 0"),
            ("only another architecture", lambda: self.records.append(other_arch), "found 0"),
            ("two versions", lambda: (self.serve_kernel(), self.serve_kernel(version="6.18.67-r0")), "found 2"),
            ("the same record twice", twice, "found 2"),
        ]
        for previous in (True, False):
            for index, (label, serve, expect) in enumerate(cases):
                with self.subTest(label, previous=previous):
                    self.refuse(f"{previous}-{index}", serve, expect, "linux-virt", previous=previous)
                    self.assertEqual(self.downloads, [], "nothing may be downloaded")

    def test_kernel_fetch_ignores_other_packages_and_other_architectures(self):
        other_arch = alpine.IndexRecord(
            P="linux-virt", V="9.9.9-r0", A="x86_64", C=control_checksum(b"x86")
        )
        self.records.append(other_arch)
        self.fetch_ok()
        self.assertEqual(self.downloads[0][3], f"linux-virt-{VERSION}.apk")
        self.assert_matching_outputs(make_image(), VERSION)

    def test_kernel_fetch_with_a_missing_module_ends_with_exit_1_and_names_it(self):
        for index, module in enumerate(MODULES):
            with self.subTest(module=module):
                self.refuse(
                    f"missing-{index}",
                    lambda: self.serve_kernel(omit=(module,)),
                    f"module {module} is missing",
                )
        self.refuse("missing-first-run", lambda: self.serve_kernel(omit=("ext4",)), "module ext4 is missing", previous=False)

    def test_kernel_fetch_with_a_duplicated_module_ends_with_exit_1_and_names_it(self):
        for index, module in enumerate(MODULES):
            with self.subTest(module=module):
                self.refuse(
                    f"duplicate-{index}",
                    lambda: self.serve_kernel(duplicate=(module,)),
                    f"module {module} appears 2 times",
                )

    def test_kernel_fetch_with_a_module_that_is_not_a_regular_file_ends_with_exit_1(self):
        for index, module in enumerate(MODULES):
            with self.subTest(module=module):
                self.refuse(
                    f"linked-{index}",
                    lambda: self.serve_kernel(symlink_modules=(module,)),
                    f"module {module}:",
                    "not a regular file",
                )

    def test_kernel_fetch_with_zero_or_two_virt_directories_ends_with_exit_1(self):
        lts = "6.18.66-0-lts"
        cases = {
            "no -virt directory": (dict(release=lts), "found 0"),
            "a second -virt directory": (dict(extra_virt_dirs=["6.18.67-0-virt"]), "found 2"),
            "a -virt file next to the directory": (
                dict(extra=[("lib/modules/other-virt", b"a file")]), "found 2"),
            "the only -virt entry is a symlink": (
                dict(release=lts, extra=[("lib/modules/link-virt", b"", tarfile.SYMTYPE, lts, 0o777)]),
                "not a directory"),
        }
        for index, (label, (options, expect)) in enumerate(cases.items()):
            with self.subTest(label):
                self.refuse(f"virt-{index}", lambda: self.serve_kernel(**options), expect)

    def test_kernel_fetch_with_a_damaged_or_missing_kernel_ends_with_exit_1(self):
        image = make_image()
        good = make_zboot(image)
        cases = {
            "compression type zstd": (dict(zboot=make_zboot(image, compression=b"zstd")), "compression type", "zstd"),
            "a raw Image in place of the zboot file": (dict(zboot=image), "not an EFI zboot image"),
            "an empty kernel file": (dict(zboot=b""), "not an EFI zboot image"),
            "a truncated zboot file": (dict(zboot=good[:-9]), "beyond the end"),
            "a payload without the arm64 mark": (dict(zboot=make_zboot(b"\x00" * 600)), "not an arm64 Image"),
            "no kernel file": (dict(no_kernel=True), "exactly one file boot/vmlinuz*, found 0"),
            "two kernel files": (dict(extra_boot=["vmlinuz-lts"]), "exactly one file boot/vmlinuz*, found 2"),
            "a kernel symlink": (
                dict(no_kernel=True, extra=[("boot/vmlinuz-virt", b"", tarfile.SYMTYPE, "/etc/hosts", 0o777)]),
                "not a regular file"),
        }
        for index, (label, (options, *expect)) in enumerate(cases.items()):
            with self.subTest(label):
                self.refuse(f"kernel-{index}", lambda: self.serve_kernel(**options), *expect)
        self.refuse("kernel-first-run", lambda: self.serve_kernel(zboot=image), "not an EFI zboot image", previous=False)

    def test_kernel_fetch_extracts_nothing_from_an_apk_that_fails_verification(self):
        apk, record = kernel_apk()
        flipped = lambda data, at: data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]
        wrong_checksum = alpine.IndexRecord(
            P=record.P, V=record.V, A=record.A, C=control_checksum(b"another control stream"), S=record.S
        )
        cases = {
            "a flipped byte in the data stream": (flipped(apk, len(apk) - 40), record),
            "a flipped byte in the gzip trailer": (flipped(apk, len(apk) - 3), record),
            "a control checksum that does not match": (apk, wrong_checksum),
            "a file that ends early": (apk[:-20], record),
            "a byte after the third stream": (apk + b"\0", record),
            "bytes that are not an apk": (b"not an apk file", record),
        }
        calls = []
        real_members, real_extract = alpine.members_from_tar, alpine.extract_member
        self.patch_object(
            alpine, "members_from_tar",
            lambda *a, **k: (calls.append("members_from_tar"), real_members(*a, **k))[1],
        )
        self.patch_object(
            alpine, "extract_member",
            lambda *a, **k: (calls.append("extract_member"), real_extract(*a, **k))[1],
        )
        for index, (label, (data, used_record)) in enumerate(cases.items()):
            with self.subTest(label):
                def serve():
                    calls.clear()  # the older kernel's install parsed and extracted its package
                    self.served[f"{record.P}-{record.V}.apk"] = data
                    self.records.append(used_record)
                self.refuse(f"verify-{index}", serve, f"linux-virt-{VERSION}.apk")
                self.assertEqual(calls, [], "nothing may be read from an unverified file")
                self.assertEqual(
                    os.listdir(os.path.join(self.cache, "dl")),
                    [f"linux-virt-{OLD_VERSION}.apk"],
                    "a refused file is not kept",
                )

    def test_kernel_fetch_with_a_failing_index_or_download_ends_with_exit_1(self):
        def index_fails(*args, **kwargs):
            raise alpine.VerificationError("index signature does not verify")

        def download_fails(*args, **kwargs):
            raise OSError("curl failed with exit status 6")

        for label, target, function, expect in [
            ("index", "load_index", index_fails, "index signature does not verify"),
            ("download", "download", download_fails, "curl failed with exit status 6"),
        ]:
            with self.subTest(label):
                self.reset(label)
                before = self.install_old_outputs()
                self.serve_kernel()
                with mock.patch.object(alpine, target, function):
                    status, text = self.run_script()
                self.assert_failed_and_unchanged(before, status, text, expect)
                self.assertEqual(os.listdir(os.path.join(self.cache, "dl")), [f"linux-virt-{OLD_VERSION}.apk"])

    def test_kernel_fetch_refuses_a_package_that_the_member_extractor_refuses(self):
        rel = f"lib/modules/{RELEASE}"
        cases = {
            "a .. name": ([("lib/modules/../../evil", b"x")], "evil"),
            "a FIFO among the unselected members": ([("usr/pipe", b"", tarfile.FIFOTYPE)], None),
            "a device among the unselected members": ([("usr/null", b"", tarfile.CHRTYPE)], None),
            "a name that collides when case is folded": ([(f"{rel}/MODULES.DEP", b"x")], None),
            "a hard link to a member that was not extracted": (
                [(f"{rel}/linked", b"", tarfile.LNKTYPE, "usr/share/doc-linux-virt", 0o644)], None),
        }
        for index, (label, (extra, escaped)) in enumerate(cases.items()):
            with self.subTest(label):
                self.refuse(f"refused-{index}", lambda: self.serve_kernel(extra=extra))
                if escaped:
                    self.assertFalse(os.path.lexists(os.path.join(self.cache, escaped)))

    def test_kernel_fetch_with_a_write_that_fails_removes_staging_and_image_new(self):
        for failing_call, label in [(1, "the Image.new write"), (2, "the VERSION write")]:
            with self.subTest(label):
                self.reset(f"write-{failing_call}")
                before = self.install_old_outputs()
                self.serve_kernel()
                real_write, calls, present = FK._write_new_file, [], []

                def write(path, data, mode):
                    calls.append(path)
                    if len(calls) == failing_call:
                        present.append(
                            (os.path.lexists(os.path.join(self.cache, "kroot.new")),
                             os.path.lexists(os.path.join(self.cache, "Image.new")))
                        )
                        raise OSError(28, "No space left on device", path)
                    return real_write(path, data, mode)

                with mock.patch.object(FK, "_write_new_file", write):
                    status, text = self.run_script()
                self.assert_failed_and_unchanged(before, status, text, "No space left on device")
                self.assertEqual(len(calls), failing_call)
                # The failure came when staging existed (and Image.new too, for the second write).
                self.assertEqual(present, [(True, failing_call == 2)])

    def test_kernel_fetch_failure_text_is_one_printable_ascii_line(self):
        weird = "bad\nname\x1b[31m" + chr(233) + chr(0x1F600)
        for error in (
            OSError(weird), alpine.PinsError(weird), alpine.VerificationError(weird),
            alpine.ExtractionError(weird), FK.ModuleSetError(weird), FK.ZbootError(weird),
        ):
            with self.subTest(type(error).__name__):
                def run(cache, pins, error=error):
                    raise error
                with mock.patch.object(FK, "run", run):
                    status, text = self.run_script()
                self.assertEqual(status, 1)
                self.assertEqual(text.count("\n"), 1, ascii(text))
                self.assertTrue(text.startswith("fetch-kernel.py: bad\\nname\\x1b[31m"), ascii(text))
                self.assertTrue(text.isascii() and text[:-1].isprintable(), ascii(text))
                self.assertNotIn("Traceback", text)

    def test_kernel_fetch_does_not_hide_other_exceptions(self):
        def run(cache, pins):
            raise KeyError("a bug, not a fetch failure")

        with mock.patch.object(FK, "run", run), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(KeyError):
                FK.main(["--cache", self.cache])


class KernelStaleStateTests(FlowCase):
    """Requirement 11 criteria 8, 9 and 11: leftovers go, and an interrupted swap is repaired."""

    def make_junk(self):
        write_file(os.path.join(self.cache, "kroot.new", "junk-file"), b"stale")
        write_file(os.path.join(self.cache, "kroot.new", "deep", "deeper", "junk"), b"stale")
        write_file(os.path.join(self.cache, "kroot.old", "lib", "modules", "old-virt", "x.ko.gz"), b"stale")
        write_file(os.path.join(self.cache, "Image.new"), b"stale image")
        os.chmod(os.path.join(self.cache, "kroot.new", "deep", "deeper"), 0o500)
        os.chmod(os.path.join(self.cache, "kroot.old", "lib"), 0o500)

    def test_kernel_fetch_removes_stale_new_and_old_paths_before_it_starts(self):
        self.serve_kernel()
        self.make_junk()
        status, text = self.run_script()
        self.assertEqual((status, text), (0, ""))
        self.assert_matching_outputs(make_image(), VERSION)
        names = self.kroot_tree()
        for rel in names:
            self.assertNotIn("junk", rel)
            self.assertNotIn("old-virt", rel)
        clean = self.path("clean-cache")
        status, text = self.run_script(cache=clean)
        self.assertEqual((status, text), (0, ""))
        self.assertEqual(snapshot_tree(os.path.join(clean, "kroot")), snapshot_tree(os.path.join(self.cache, "kroot")))
        self.assertEqual(read_file(os.path.join(clean, "Image")), read_file(os.path.join(self.cache, "Image")))

    def test_kernel_fetch_removes_stale_paths_when_it_ends_in_failure_too(self):
        self.serve_kernel(omit=("jbd2",))
        self.make_junk()
        status, text = self.run_script()
        self.assert_clean_failure(status, text)
        self.assertIn("module jbd2 is missing", text)
        self.assert_no_leftovers()
        self.assertEqual(self.outputs(), (None, None))

    def test_kernel_fetch_removes_stale_symlinks_without_following_them(self):
        outside = self.make_dir("outside")
        write_file(os.path.join(outside, "sentinel"), b"keep me")
        outside_file = write_file(self.path("outside-file"), b"keep me too")
        os.makedirs(self.cache)
        os.symlink(outside, os.path.join(self.cache, "kroot.new"))
        os.symlink(outside, os.path.join(self.cache, "kroot.old"))
        os.symlink(outside_file, os.path.join(self.cache, "Image.new"))
        self.serve_kernel()
        status, text = self.run_script()
        self.assertEqual((status, text), (0, ""))
        self.assertEqual(snapshot_tree(outside), [("sentinel", "f", 0o644, b"keep me")])
        self.assertEqual(read_file(outside_file), b"keep me too")
        self.assert_matching_outputs(make_image(), VERSION)
        for name in ("kroot", "Image"):
            self.assertFalse(os.path.islink(os.path.join(self.cache, name)), name)

    def test_kernel_fetch_does_not_write_through_a_symlink_at_image_or_kroot(self):
        outside = self.make_dir("outside")
        outside_file = write_file(self.path("outside-file"), b"keep me")
        os.makedirs(self.cache)
        os.symlink(outside, os.path.join(self.cache, "kroot"))
        os.symlink(outside_file, os.path.join(self.cache, "Image"))
        self.serve_kernel()
        status, text = self.run_script()
        self.assertEqual((status, text), (0, ""))
        self.assertEqual(os.listdir(outside), [])
        self.assertEqual(read_file(outside_file), b"keep me")
        self.assertFalse(os.path.islink(os.path.join(self.cache, "kroot")))
        self.assertFalse(os.path.islink(os.path.join(self.cache, "Image")))
        self.assert_matching_outputs(make_image(), VERSION)

    def test_kernel_fetch_after_a_kill_between_the_swap_steps_leaves_complete_outputs(self):
        states = {
            1: ["Image", "Image.new", "dl", "go.mod", "kroot", "kroot.new"],
            2: ["Image", "Image.new", "dl", "go.mod", "kroot.new", "kroot.old"],
            3: ["Image", "Image.new", "dl", "go.mod", "kroot", "kroot.old"],
            4: ["Image", "dl", "go.mod", "kroot", "kroot.old"],
        }
        for step, names in states.items():
            with self.subTest(killed_before_step=step):
                self.reset(f"kill-{step}")
                self.install_old_outputs()
                self.serve_kernel()
                with self.killed_before_swap_step(step), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(Killed):
                        FK.main(["--cache", self.cache, "--pins", self.pins])
                self.assertEqual(self.cache_names(), names)
                status, text = self.run_script()
                self.assertEqual((status, text), (0, ""))
                self.assert_matching_outputs(make_image(), VERSION)
                self.assertEqual(self.cache_names(), ["Image", "dl", "go.mod", "kroot"])
                self.assertNotIn(OLD_RELEASE, " ".join(self.kroot_tree()))

    def test_kernel_fetch_repairs_a_state_with_no_kroot_and_a_complete_kroot_old(self):
        self.reset("repair")
        self.install_old_outputs()
        cache = self.cache
        os.rename(os.path.join(cache, "kroot"), os.path.join(cache, "kroot.old"))
        self.assertEqual(self.cache_names(), ["Image", "dl", "go.mod", "kroot.old"])
        self.serve_kernel()
        status, text = self.run_script()
        self.assertEqual((status, text), (0, ""))
        self.assert_matching_outputs(make_image(), VERSION)
        self.assertEqual(self.cache_names(), ["Image", "dl", "go.mod", "kroot"])


class KernelFetchIdempotencePropertyTests(FlowCase):
    """Property 10: Kernel-fetch idempotence (requirement 11 criteria 12 and 13).

    **Validates: Requirements 11.12, 11.13**

    Each case is a synthetic verified linux-virt package. The fetch runs twice
    against the same mocked download; kroot/ (paths, types, modes, symlink
    targets, bytes) and Image are identical across the runs, and in each run
    Image equals the unwrapped boot/vmlinuz* of kroot/.
    """

    SEED = 0x9115_000A
    CASES = 50
    NAMES = ("a", "b", "c", "kernel", "fs", "net", "drivers", "block", "x9", "vsock", "ext4d")

    @classmethod
    def _case(cls, rng):
        major, minor, patch, rev = 6, rng.randrange(0, 30), rng.randrange(0, 200), rng.randrange(0, 5)
        return {
            "seed": rng.getrandbits(32),
            "release": f"{major}.{minor}.{patch}-{rev}-virt",
            "version": f"{major}.{minor}.{patch}-r{rev}",
            "image_size": rng.choice([64, 65, 500, rng.randrange(64, 4000)]),
            "file_mode": rng.choice([0o644, 0o600, 0o755, 0o444]),
            "dir_mode": rng.choice([0o755, 0o750, 0o700, 0o555, 0o500]),
            "prefix": rng.choice(["", "", "./"]),
            "kernel_name": rng.choice(["vmlinuz-virt", "vmlinuz"]),
            "trailing": rng.choice([0, 0, 1, 100, 5000]),
            "modules_files": rng.randrange(0, 6),
            "unwanted": rng.randrange(0, 5),
            "links": rng.randrange(0, 3),
            "stale": rng.random() < 0.4,
            "drop_dl": rng.random() < 0.4,
        }

    @classmethod
    def _options(cls, case):
        """(image, keyword arguments for kernel_apk) for a case; every byte comes from the seed."""
        rng = random.Random(case["seed"])
        image = make_image(rng, size=case["image_size"])
        trailing = bytes(rng.getrandbits(8) for _ in range(case["trailing"]))
        zboot = make_zboot(image, trailing=trailing)
        release = case["release"]
        module_dirs = {
            module: "/".join(["kernel"] + [rng.choice(cls.NAMES) for _ in range(rng.randrange(0, 4))])
            for module in MODULES
        }
        extra = []
        for index in range(case["modules_files"]):
            body = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 80)))
            extra.append((f"lib/modules/{release}/modules.f{index}", body, tarfile.REGTYPE, "", case["file_mode"]))
        for index in range(case["links"]):
            target = rng.choice(["/boot/vmlinuz-virt", "kernel", "../x", "modules.dep"])
            extra.append((f"lib/modules/{release}/link{index}", b"", tarfile.SYMTYPE, target, 0o777))
        for index in range(case["unwanted"]):
            extra.append((rng.choice(["usr/share", "usr/lib", "etc", "boot/dtbs-virt"]) + f"/f{index}", b"zz"))
        options = dict(
            release=release, zboot=zboot, module_dirs=module_dirs, extra=extra,
            file_mode=case["file_mode"], dir_mode=case["dir_mode"], prefix=case["prefix"],
            kernel_name=case["kernel_name"], version=case["version"],
        )
        return image, options

    def _check(self, case):
        self.reset(f"case-{case['seed']}")
        image, options = self._options(case)
        self.serve_kernel(**options)
        status, text = self.run_script()
        self.assertEqual((status, text), (0, ""))
        self.assert_matching_outputs(image, case["version"])
        first = (snapshot_tree(os.path.join(self.cache, "kroot")), read_file(os.path.join(self.cache, "Image")))
        if case["stale"]:
            write_file(os.path.join(self.cache, "kroot.new", "stale"), b"stale")
            write_file(os.path.join(self.cache, "kroot.old", "stale"), b"stale")
            write_file(os.path.join(self.cache, "Image.new"), b"stale")
        if case["drop_dl"]:
            shutil.rmtree(os.path.join(self.cache, "dl"))
        status, text = self.run_script()
        self.assertEqual((status, text), (0, ""))
        self.assert_matching_outputs(image, case["version"])
        second = (snapshot_tree(os.path.join(self.cache, "kroot")), read_file(os.path.join(self.cache, "Image")))
        self.assertEqual(first, second)
        self.assertEqual(self.downloads.count(self.downloads[0]), 2 if case["drop_dl"] else 1)

    # Feature: guest-image, Property 10: Kernel-fetch idempotence
    def test_kernel_fetch_idempotence_property(self):
        self._for_all(self.SEED, self.CASES, self._case, self._check)

    def test_kernel_fetch_idempotence_generator_covers_the_cases(self):
        rng = random.Random(self.SEED)
        cases = [self._case(rng) for _ in range(self.CASES)]
        self.assertEqual(len(cases), 50)
        self.assertEqual({case["stale"] for case in cases}, {True, False})
        self.assertEqual({case["drop_dl"] for case in cases}, {True, False})
        self.assertEqual({case["prefix"] for case in cases}, {"", "./"})
        self.assertEqual({case["kernel_name"] for case in cases}, {"vmlinuz-virt", "vmlinuz"})
        self.assertEqual({case["dir_mode"] for case in cases}, {0o755, 0o750, 0o700, 0o555, 0o500})
        self.assertEqual({case["file_mode"] for case in cases}, {0o644, 0o600, 0o755, 0o444})
        self.assertTrue(any(case["trailing"] for case in cases))
        self.assertTrue(any(case["links"] for case in cases))
        self.assertTrue(any(case["unwanted"] for case in cases))
        self.assertEqual(len({case["release"] for case in cases}), len(cases))
        depths = set()
        for case in cases:
            _, options = self._options(case)
            depths |= {len(path.split("/")) for path in options["module_dirs"].values()}
        self.assertEqual(depths, {1, 2, 3, 4})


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
        sources = {}
        names = self.all_test_names()
        self.assertEqual(len(names), len(set(names)), "test names must be unique in the module")
        self.assertTrue(SECURITY_RULES)
        for entry in SECURITY_RULES:
            with self.subTest(old=entry["old"][:50]):
                self.assertEqual(set(entry), {"criteria", "rule", "tests", "file", "old", "new"})
                self.assertEqual(entry["file"], "image/fetch-kernel.py")
                source = sources.setdefault(entry["file"], read_file(SCRIPT_PATH).decode("utf-8"))
                self.assertEqual(source.count(entry["old"]), 1, "old text must occur once")
                self.assertNotEqual(entry["old"], entry["new"])
                compile(source.replace(entry["old"], entry["new"]), "fetch-kernel.py", "exec")
                self.assertTrue(entry["tests"])
                for test_name in entry["tests"]:
                    holders = [name for name in names if test_name in name]
                    self.assertEqual(holders, [test_name], test_name)

    def test_security_rules_register_covers_the_required_criteria(self):
        covered = {entry["criteria"] for entry in SECURITY_RULES}
        self.assertTrue({"11.3", "11.10", "12.3", "12.6"} <= covered, covered)


# ===========================================================================
# 4. SECURITY_RULES (the Security_Rule_Register of this module)
# ===========================================================================
#
# One entry per mutation, in the format of test_alpine.py: "file" is relative to
# the repository root, "old" occurs exactly once in that file, and "tests" are
# bare test-method names, each unique in this module and not contained in another
# method name; at least one must fail on the mutated copy.

SECURITY_RULES = [
    # Requirement 12 criterion 3: only a gzip payload is unwrapped.
    {
        "criteria": "12.3",
        "rule": "a compression type other than gzip is refused",
        "tests": ["test_zboot_compression_type_other_than_gzip_is_refused_and_named"],
        "file": "image/fetch-kernel.py",
        "old": 'if compression != b"gzip":',
        "new": "if False:",
    },
    {
        "criteria": "12.3",
        "rule": "the compression type must be exactly gzip, not start with it",
        "tests": ["test_zboot_compression_type_other_than_gzip_is_refused_and_named"],
        "file": "image/fetch-kernel.py",
        "old": 'if compression != b"gzip":',
        "new": 'if not compression.startswith(b"gzip"):',
    },
    # Requirement 12 criterion 6: the unwrapped bytes must be an arm64 Image.
    {
        "criteria": "12.6",
        "rule": "the ARM mark and the minimum length are both checked",
        "tests": [
            "test_zboot_payload_without_the_arm64_mark_is_refused",
            "test_zboot_payload_under_64_bytes_is_refused_even_with_the_mark",
        ],
        "file": "image/fetch-kernel.py",
        "old": (
            "    if (\n"
            "        len(image) < ZBOOT_HEADER_SIZE\n"
            "        or image[ARM64_MAGIC_OFFSET : ARM64_MAGIC_OFFSET + 4] != ARM64_MAGIC\n"
            "    ):\n"
        ),
        "new": "    if False:\n",
    },
    {
        "criteria": "12.6",
        "rule": "the ARM mark is checked",
        "tests": ["test_zboot_payload_without_the_arm64_mark_is_refused"],
        "file": "image/fetch-kernel.py",
        "old": (
            "        len(image) < ZBOOT_HEADER_SIZE\n"
            "        or image[ARM64_MAGIC_OFFSET : ARM64_MAGIC_OFFSET + 4] != ARM64_MAGIC\n"
        ),
        "new": "        len(image) < ZBOOT_HEADER_SIZE\n",
    },
    {
        "criteria": "12.6",
        "rule": "the minimum length of 64 bytes is checked",
        "tests": ["test_zboot_payload_under_64_bytes_is_refused_even_with_the_mark"],
        "file": "image/fetch-kernel.py",
        "old": (
            "        len(image) < ZBOOT_HEADER_SIZE\n"
            "        or image[ARM64_MAGIC_OFFSET : ARM64_MAGIC_OFFSET + 4] != ARM64_MAGIC\n"
        ),
        "new": "        image[ARM64_MAGIC_OFFSET : ARM64_MAGIC_OFFSET + 4] != ARM64_MAGIC\n",
    },
    # Requirement 11 criterion 3: only the three selections are extracted.
    {
        "criteria": "11.3",
        "rule": "every member is extracted",
        "tests": ["test_kernel_fetch_skips_every_member_outside_the_three_selections"],
        "file": "image/fetch-kernel.py",
        "old": (
            '    parts = normalized_name(name).split("/")\n'
            '    if len(parts) == 2 and parts[0] == "boot":\n'
            '        return parts[1].startswith(("vmlinuz", "config"))\n'
            '    return len(parts) >= 2 and parts[0] == "lib" and parts[1] == "modules"\n'
        ),
        "new": "    return True\n",
    },
    {
        "criteria": "11.3",
        "rule": "every boot/<name> is extracted, not only vmlinuz* and config*",
        "tests": ["test_kernel_fetch_skips_every_member_outside_the_three_selections"],
        "file": "image/fetch-kernel.py",
        "old": 'return parts[1].startswith(("vmlinuz", "config"))',
        "new": "return True",
    },
    {
        "criteria": "11.3",
        "rule": "the config selection also takes System.map",
        "tests": ["test_kernel_fetch_skips_every_member_outside_the_three_selections"],
        "file": "image/fetch-kernel.py",
        "old": 'return parts[1].startswith(("vmlinuz", "config"))',
        "new": 'return parts[1].startswith(("vmlinuz", "config", "System"))',
    },
    {
        "criteria": "11.3",
        "rule": "lib/modules is matched by prefix, so lib/modulesx is extracted",
        "tests": ["test_kernel_fetch_skips_every_member_outside_the_three_selections"],
        "file": "image/fetch-kernel.py",
        "old": 'parts[1] == "modules"',
        "new": 'parts[1].startswith("modules")',
    },
    {
        "criteria": "11.3",
        "rule": "members below usr are extracted as well as lib/modules",
        "tests": ["test_kernel_fetch_skips_every_member_outside_the_three_selections"],
        "file": "image/fetch-kernel.py",
        "old": 'parts[0] == "lib" and parts[1] == "modules"',
        "new": 'parts[0] in ("lib", "usr") and parts[1] in ("modules", "bin", "share", "lib")',
    },
    # Requirement 11 criterion 5: the Module_Set is checked before anything is swapped in.
    {
        "criteria": "11.5",
        "rule": "the module set is checked",
        "tests": [
            "test_kernel_fetch_with_a_missing_module_ends_with_exit_1_and_names_it",
            "test_kernel_fetch_with_a_duplicated_module_ends_with_exit_1_and_names_it",
        ],
        "file": "image/fetch-kernel.py",
        "old": "    check_module_set(staging)\n",
        "new": "    pass\n",
    },
    # Requirement 11 criterion 10: a failed run leaves kroot/ and Image alone and cleans up after itself.
    {
        "criteria": "11.10",
        "rule": "a failed run removes kroot.new and Image.new",
        "tests": [
            "test_kernel_fetch_with_a_missing_module_ends_with_exit_1_and_names_it",
            "test_kernel_fetch_with_a_write_that_fails_removes_staging_and_image_new",
        ],
        "file": "image/fetch-kernel.py",
        "old": (
            "        alpine.remove_tree(staging)\n"
            "        alpine.remove_tree(image_new)\n"
            "        raise\n"
        ),
        "new": "        raise\n",
    },
    {
        "criteria": "11.10",
        "rule": "a failed run removes Image.new",
        "tests": ["test_kernel_fetch_with_a_write_that_fails_removes_staging_and_image_new"],
        "file": "image/fetch-kernel.py",
        "old": (
            "        alpine.remove_tree(image_new)\n"
            "        raise\n"
        ),
        "new": "        raise\n",
    },
    {
        "criteria": "11.10",
        "rule": "a failed run removes kroot.new",
        "tests": ["test_kernel_fetch_with_a_missing_module_ends_with_exit_1_and_names_it"],
        "file": "image/fetch-kernel.py",
        "old": (
            "        alpine.remove_tree(staging)\n"
            "        alpine.remove_tree(image_new)\n"
        ),
        "new": "        alpine.remove_tree(image_new)\n",
    },
    {
        "criteria": "11.10",
        "rule": "the existing kroot is not removed before the new one is complete",
        "tests": [
            "test_kernel_fetch_with_a_missing_module_ends_with_exit_1_and_names_it",
            "test_kernel_fetch_with_a_damaged_or_missing_kernel_ends_with_exit_1",
        ],
        "file": "image/fetch-kernel.py",
        "old": "        os.mkdir(staging)\n",
        "new": '        alpine.remove_tree(os.path.join(cache, "kroot"))\n        os.mkdir(staging)\n',
    },
    {
        "criteria": "11.10",
        "rule": "the existing Image is not removed before the new one is complete",
        "tests": [
            "test_kernel_fetch_with_a_missing_module_ends_with_exit_1_and_names_it",
            "test_kernel_fetch_with_a_damaged_or_missing_kernel_ends_with_exit_1",
        ],
        "file": "image/fetch-kernel.py",
        "old": "        os.mkdir(staging)\n",
        "new": '        alpine.remove_tree(os.path.join(cache, "Image"))\n        os.mkdir(staging)\n',
    },
]
