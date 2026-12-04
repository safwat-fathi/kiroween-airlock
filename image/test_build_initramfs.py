"""Tests for image/build-initramfs.sh (the Initramfs_Builder).

Every test runs the script with /bin/sh in a subprocess against a synthetic Cache_Dir in a Temp_Dir. The
Cache_Dir holds a fake `init`, twelve fake module files below one `kroot/lib/modules/<release>-virt` directory,
and a `VERSION` file. Nothing here touches the real image/cache, the real home directory or the network.

Requirements covered: 1.7, 1.9 to 1.13, 2.10, 13.2 to 13.5, 13.7 to 13.14, 21.14, 22.6, 22.8.

SECURITY_RULES (the Security_Rule_Register of this module, requirement 22.8) is read by image/test_mutations.py.
Each entry holds:
    criteria  the requirement criterion the rule states
    tests     names of test methods in this module that must fail when the rule is removed
              (method names are unique within this module)
    file      the file to mutate, relative to the repository root
    old, new  a text that occurs exactly once in `file`, and the text that removes or inverts the rule
"""

import hashlib
import os
import random
import re
import resource
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(HERE, "build-initramfs.sh")
PROG = "build-initramfs.sh"
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"

# Every program the script runs, plus the ones these tests run. A missing tool fails the test and names the tool.
REQUIRED_TOOLS = (
    "/bin/sh",
    "/usr/bin/cpio",
    "/usr/bin/gzip",
    "/usr/bin/find",
    "/usr/bin/sort",
    "/usr/bin/mktemp",
    "/bin/mkdir",
    "/bin/cp",
    "/bin/chmod",
    "/bin/rm",
    "/bin/mv",
)

# The Module_Set, and where each module sits below lib/modules/<release>-virt in the synthetic kernel tree.
MODULE_DIRS = {
    "netfs": "kernel/fs/netfs",
    "9pnet": "kernel/net/9p",
    "9pnet_fd": "kernel/net/9p",
    "9p": "kernel/fs/9p",
    "vsock": "kernel/net/vmw_vsock",
    "vmw_vsock_virtio_transport_common": "kernel/net/vmw_vsock",
    "vmw_vsock_virtio_transport": "kernel/net/vmw_vsock",
    "crc16": "kernel/lib",
    "mbcache": "kernel/fs",
    "jbd2": "kernel/fs/jbd2",
    "ext4": "kernel/fs/ext4",
    "virtio_blk": "kernel/drivers/block",
}
MODULES = tuple(MODULE_DIRS)
RELEASE = "6.18.66-0-virt"
# The error line names the init file: ".../init", and not the "initramfs" in the temp directory name.
INIT_MENTION = r"/init(?![\w.])"

EXPECTED_NAMES = sorted(
    ["init", "modules", "proc", "sys", "dev", "workspace"] + [f"modules/{m}.ko.gz" for m in MODULES]
)

INIT_BYTES = b"#fake guest init\n" + bytes(range(256))
PREVIOUS = b"previous initramfs.gz: a failed run must leave this byte-identical\n"
HOST_FILE = b"HOST FILE OUTSIDE THE CACHE\n"

FAKE_TOOLS = (
    "curl", "openssl", "tar", "cpio", "gzip", "find", "sort", "mktemp", "mkdir", "cp", "chmod", "rm", "mv",
)


# ---------------------------------------------------------------------------
# Fixture builders and observers
# ---------------------------------------------------------------------------

def write_file(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def module_payload(name):
    return b"\x1f\x8b fake module " + name.encode() + b"\n" + bytes(range(256))


def tiny_payload(name):
    return name.encode() + b"\n"


def compressible_payload(name):
    unit = name.encode() + b"-"
    return unit * (20000 // len(unit))


def module_path(cache, name, release=RELEASE):
    return os.path.join(cache, "kroot", "lib", "modules", release, MODULE_DIRS[name], name + ".ko.gz")


def build_kroot(cache, releases, version, payload):
    kroot = os.path.join(cache, "kroot")
    os.makedirs(kroot)
    if version:
        write_file(os.path.join(kroot, "VERSION"), b"6.18.66-r0\n")
    write_file(os.path.join(kroot, "boot", "config-virt"), b"CONFIG_FAKE=y\n")
    for release in releases:
        base = os.path.join(kroot, "lib", "modules", release)
        for m in MODULES:
            write_file(module_path(cache, m, release), payload(m))
        # Decoys that must never reach the archive.
        write_file(os.path.join(base, "modules.dep"), b"kernel/fs/9p/9p.ko.gz:\n")
        write_file(os.path.join(base, "kernel", "drivers", "net", "other.ko.gz"), b"decoy module\n")
        os.symlink("/boot/vmlinuz-virt", os.path.join(base, "vmlinuz"))


def snapshot(root):
    """Map every entry below root to its type, mode and content digest, without following symlinks."""
    snap = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                snap[rel] = ("symlink", os.readlink(path))
            elif stat.S_ISDIR(st.st_mode):
                snap[rel] = ("dir", stat.S_IMODE(st.st_mode))
            elif stat.S_ISREG(st.st_mode):
                snap[rel] = ("file", stat.S_IMODE(st.st_mode), hashlib.sha256(read_bytes(path)).hexdigest())
            else:
                snap[rel] = ("other", st.st_mode)
    return snap


def changed_paths(before, after):
    return sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))


def _normalize(name):
    return name[2:] if name.startswith("./") else name


def read_archive(path):
    """Decompress and list an initramfs.gz the way requirement 13 criteria 10 and 11 do."""
    gz = subprocess.run(["/usr/bin/gzip", "-dc", path], capture_output=True, timeout=120)
    if gz.returncode != 0:
        raise AssertionError(f"gzip -dc {path} failed: {gz.stderr!r}")
    data = gz.stdout
    short = subprocess.run(["/usr/bin/cpio", "-it"], input=data, capture_output=True, timeout=120)
    if short.returncode != 0:
        raise AssertionError(f"cpio -it failed: {short.stderr!r}")
    verbose = subprocess.run(["/usr/bin/cpio", "-itv"], input=data, capture_output=True, timeout=120)
    if verbose.returncode != 0:
        raise AssertionError(f"cpio -itv failed: {verbose.stderr!r}")
    raw = short.stdout.decode().splitlines()
    modes = {}
    for line in verbose.stdout.decode().splitlines():
        parts = line.split()
        if parts and re.fullmatch(r"[-dlcbps][rwxsStT-]{9}", parts[0]):
            modes[_normalize(parts[-1])] = parts[0]
    names = sorted(_normalize(n) for n in raw if _normalize(n) not in (".", ""))
    return {"raw": raw, "names": names, "modes": modes, "data": data}


def unpack_archive(data, dest):
    os.makedirs(dest)
    result = subprocess.run(["/usr/bin/cpio", "-id"], input=data, cwd=dest, capture_output=True, timeout=120)
    if result.returncode != 0:
        raise AssertionError(f"cpio -id failed: {result.stderr!r}")


def token(name):
    """A regex that matches `name` as a whole word, so that module 9p is not found inside 9pnet."""
    return rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])"


# ---------------------------------------------------------------------------
# Hermetic base class (requirement 22.3, 22.4)
# ---------------------------------------------------------------------------

class InitramfsCase(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        for tool in REQUIRED_TOOLS:
            if not os.access(tool, os.X_OK):
                self.fail(f"required tool is missing or not executable: {tool}")
        self._tmpdir = tempfile.TemporaryDirectory(prefix="test-initramfs-")
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp = os.path.realpath(self._tmpdir.name)
        self.env = {
            "PATH": SYSTEM_PATH,
            "HOME": os.path.join(self.tmp, "home"),
            "AIRLOCK_STATE": os.path.join(self.tmp, "state"),
            "AIRLOCK_HOME": os.path.join(self.tmp, "airlock-home"),
            "AIRLOCK_CACHE": os.path.join(self.tmp, "airlock-cache"),
            "TMPDIR": os.path.join(self.tmp, "tmpdir"),
        }
        os.makedirs(self.env["TMPDIR"])
        env_patch = mock.patch.dict(os.environ, {k: v for k, v in self.env.items() if k != "PATH"})
        env_patch.start()
        self.addCleanup(env_patch.stop)

        def no_network(*args, **kwargs):
            raise OSError("network access is disabled in the Test_Suite")

        for target in ("connect", "connect_ex"):
            patch = mock.patch.object(socket.socket, target, no_network)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(socket, "create_connection", no_network)
        patch.start()
        self.addCleanup(patch.stop)

    # -- fixtures ----------------------------------------------------------

    def make_cache(self, *parts, init=INIT_BYTES, version=True, releases=(RELEASE,),
                   payload=module_payload, previous=PREVIOUS):
        cache = os.path.join(self.tmp, *parts)
        os.makedirs(cache)
        if init is not None:
            write_file(os.path.join(cache, "init"), init, 0o600)
        build_kroot(cache, releases, version, payload)
        if previous is not None:
            write_file(os.path.join(cache, "initramfs.gz"), previous)
        return cache

    def script_copy(self):
        """A copy of the script in its own directory, for runs that do not pass --cache."""
        dest = os.path.join(self.tmp, "copy", PROG)
        os.makedirs(os.path.dirname(dest))
        shutil.copy(SCRIPT, dest)
        return dest

    # -- running -----------------------------------------------------------

    def run_script(self, args, *, script=SCRIPT, path=SYSTEM_PATH, fsize_limit=None, cwd=None):
        env = dict(self.env)
        env["PATH"] = path
        preexec = None
        if fsize_limit is not None:
            def preexec():
                resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_limit, fsize_limit))
        return subprocess.run(
            ["/bin/sh", script, *args],
            env=env,
            cwd=cwd or self.tmp,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=120,
            preexec_fn=preexec,
        )

    # -- assertions --------------------------------------------------------

    def assertErrorLine(self, stderr):
        lines = stderr.splitlines()
        self.assertEqual(len(lines), 1, f"expected exactly one line on stderr, got {stderr!r}")
        self.assertTrue(lines[0].startswith(PROG + ":"), f"stderr line does not start with '{PROG}:': {lines[0]!r}")

    def assertNoLeftovers(self, cache):
        for dirpath, dirnames, filenames in os.walk(cache):
            for name in dirnames + filenames:
                leftover = name.endswith((".part", ".new", ".old")) or (
                    name.startswith("initramfs.") and name != "initramfs.gz"
                )
                self.assertFalse(leftover, f"leftover entry: {os.path.join(dirpath, name)}")

    def assertOnlyChanged(self, before, after, allowed):
        changed = changed_paths(before, after)
        self.assertTrue(set(changed) <= set(allowed), f"unexpected changes: {changed}; allowed: {sorted(allowed)}")
        if "dl" in after:
            self.assertEqual(after["dl"][0], "dir")
            self.assertFalse([k for k in after if k.startswith("dl/")], "dl/ must stay empty")

    def assertRefused(self, cache, mention=None):
        """The script exits 1, writes one error line, and changes nothing in the cache."""
        before = snapshot(cache)
        proc = self.run_script(["--cache", cache])
        self.assertEqual(proc.returncode, 1, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
        self.assertEqual(proc.stdout, "")
        self.assertErrorLine(proc.stderr)
        if mention is not None:
            self.assertRegex(proc.stderr, mention)
        self.assertEqual(changed_paths(before, snapshot(cache)), [], "a refusal must write nothing")
        self.assertEqual(read_bytes(os.path.join(cache, "initramfs.gz")), PREVIOUS)
        self.assertNoLeftovers(cache)
        return proc


# ---------------------------------------------------------------------------
# Positive controls (requirement 13.7, 13.10 to 13.12, 13.14, 1.7, 1.13)
# ---------------------------------------------------------------------------

class BuildTests(InitramfsCase):
    def build(self, *parts, **kwargs):
        cache = self.make_cache(*parts, **kwargs)
        before = snapshot(cache)
        proc = self.run_script(["--cache", cache])
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
        after = snapshot(cache)
        self.assertOnlyChanged(before, after, {"initramfs.gz", "dl"})
        self.assertNoLeftovers(cache)
        return cache

    def test_archive_holds_exactly_the_eighteen_names(self):
        self.assertEqual(len(EXPECTED_NAMES), 18)
        cache = self.build("cache")
        archive_path = os.path.join(cache, "initramfs.gz")
        self.assertNotEqual(read_bytes(archive_path), PREVIOUS)
        archive = read_archive(archive_path)
        self.assertEqual(archive["names"], EXPECTED_NAMES)
        members = [n for n in archive["raw"] if _normalize(n) not in (".", "")]
        self.assertEqual(len(members), 18, f"duplicate or extra members: {archive['raw']}")
        self.assertEqual(members, sorted(members), "member names must be in ascending byte order")

    def test_modes_in_the_cpio_listing(self):
        cache = self.build("cache")
        modes = read_archive(os.path.join(cache, "initramfs.gz"))["modes"]
        self.assertEqual(modes["init"], "-rwxr-xr-x")
        for directory in ("modules", "proc", "sys", "dev", "workspace"):
            self.assertEqual(modes[directory], "drwxr-xr-x", directory)
        for m in MODULES:
            self.assertEqual(modes[f"modules/{m}.ko.gz"], "-rw-r--r--", m)

    def test_unpacked_files_are_byte_identical_to_their_sources(self):
        cache = self.build("cache")
        archive = read_archive(os.path.join(cache, "initramfs.gz"))
        out = os.path.join(self.tmp, "unpacked")
        unpack_archive(archive["data"], out)
        self.assertEqual(read_bytes(os.path.join(out, "init")), INIT_BYTES)
        for m in MODULES:
            self.assertEqual(read_bytes(os.path.join(out, "modules", m + ".ko.gz")), module_payload(m), m)
        for directory in ("proc", "sys", "dev", "workspace"):
            self.assertEqual(os.listdir(os.path.join(out, directory)), [], directory)

    def test_listings_are_equal_across_two_runs(self):
        cache = self.build("cache")
        first = read_archive(os.path.join(cache, "initramfs.gz"))
        proc = self.run_script(["--cache", cache])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNoLeftovers(cache)
        second = read_archive(os.path.join(cache, "initramfs.gz"))
        self.assertEqual(second["names"], first["names"])
        self.assertEqual(second["modes"], first["modes"])

    def test_stale_new_file_is_replaced_and_not_left_behind(self):
        cache = self.make_cache("cache")
        write_file(os.path.join(cache, "initramfs.gz.new"), b"stale partial output")
        proc = self.run_script(["--cache", cache])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNoLeftovers(cache)
        self.assertEqual(read_archive(os.path.join(cache, "initramfs.gz"))["names"], EXPECTED_NAMES)

    def test_default_cache_is_beside_the_script_not_the_working_directory(self):
        script = self.script_copy()
        beside = self.make_cache("copy", "cache")
        decoy = self.make_cache("elsewhere", "cache")
        decoy_before = snapshot(os.path.dirname(decoy))
        proc = self.run_script([], script=script, cwd=os.path.dirname(decoy))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(read_archive(os.path.join(beside, "initramfs.gz"))["names"], EXPECTED_NAMES)
        self.assertEqual(snapshot(os.path.dirname(decoy)), decoy_before)


# ---------------------------------------------------------------------------
# Refusals (requirement 13.2 to 13.5): exit 1, nothing written, previous archive unchanged
# ---------------------------------------------------------------------------

class RefusalTests(InitramfsCase):
    def test_symlinked_init_is_refused(self):
        host = os.path.join(self.tmp, "host-file")
        write_file(host, HOST_FILE)
        # Positive control: the same cache without the symlink builds (see BuildTests).
        for label, target in (("to a regular file", host), ("dangling", os.path.join(self.tmp, "no-such-file"))):
            with self.subTest(label):
                cache = self.make_cache(f"case-{label.replace(' ', '-')}")
                init = os.path.join(cache, "init")
                os.remove(init)
                os.symlink(target, init)
                self.assertRefused(cache, INIT_MENTION)

    def test_init_that_is_absent_empty_or_not_a_file_is_refused(self):
        def make_absent(init):
            os.remove(init)

        def make_empty(init):
            write_file(init, b"")

        def make_directory(init):
            os.remove(init)
            os.mkdir(init)

        for label, mutate in (("absent", make_absent), ("empty", make_empty), ("directory", make_directory)):
            with self.subTest(label):
                cache = self.make_cache(f"case-{label}")
                mutate(os.path.join(cache, "init"))
                self.assertRefused(cache, INIT_MENTION)

    def test_kroot_that_is_missing_or_a_symlink_is_refused(self):
        with self.subTest("missing"):
            cache = self.make_cache("case-missing")
            shutil.rmtree(os.path.join(cache, "kroot"))
            self.assertRefused(cache, r"kroot")
        with self.subTest("symlink to a complete tree"):
            donor = self.make_cache("donor-kroot")
            cache = self.make_cache("case-link")
            shutil.rmtree(os.path.join(cache, "kroot"))
            os.symlink(os.path.join(donor, "kroot"), os.path.join(cache, "kroot"))
            self.assertRefused(cache, r"kroot")
        with self.subTest("lib/modules symlinked to a complete tree"):
            donor = self.make_cache("donor-modules")
            cache = self.make_cache("case-modules-link")
            modules = os.path.join(cache, "kroot", "lib", "modules")
            shutil.rmtree(modules)
            os.symlink(os.path.join(donor, "kroot", "lib", "modules"), modules)
            self.assertRefused(cache, r"kroot/lib/modules")

    def test_missing_version_file_is_refused(self):
        cache = self.make_cache("cache", version=False)
        self.assertRefused(cache, r"VERSION")

    def test_zero_virt_directories_are_refused(self):
        def no_lib(cache):
            shutil.rmtree(os.path.join(cache, "kroot", "lib"))

        def only_another_flavour(cache):
            modules = os.path.join(cache, "kroot", "lib", "modules")
            os.rename(os.path.join(modules, RELEASE), os.path.join(modules, "6.18.66-0-lts"))

        def only_a_symlinked_virt(cache):
            donor = self.make_cache("donor")
            modules = os.path.join(cache, "kroot", "lib", "modules")
            shutil.rmtree(os.path.join(modules, RELEASE))
            os.symlink(os.path.join(donor, "kroot", "lib", "modules", RELEASE), os.path.join(modules, RELEASE))

        for label, mutate in (("no lib", no_lib), ("other flavour", only_another_flavour),
                              ("symlinked virt", only_a_symlinked_virt)):
            with self.subTest(label):
                cache = self.make_cache(f"case-{label.replace(' ', '-')}", "cache")
                mutate(cache)
                self.assertRefused(cache, r"found 0\b")

    def test_two_virt_directories_are_refused(self):
        cache = self.make_cache("cache", releases=(RELEASE, "6.19.0-0-virt"))
        self.assertRefused(cache, r"found 2\b")

    def test_missing_module_is_refused(self):
        for i, m in enumerate(MODULES):
            with self.subTest(module=m):
                cache = self.make_cache(f"case{i}")
                os.remove(module_path(cache, m))
                self.assertRefused(cache, token(m))

    def test_duplicated_module_is_refused(self):
        for i, m in enumerate(MODULES):
            with self.subTest(module=m):
                cache = self.make_cache(f"case{i}")
                write_file(os.path.join(cache, "kroot", "lib", "modules", RELEASE, "kernel", "extra", m + ".ko.gz"),
                           b"second copy")
                self.assertRefused(cache, token(m))

    def test_symlinked_module_is_refused(self):
        host = os.path.join(self.tmp, "host-file")
        write_file(host, HOST_FILE)
        for i, m in enumerate(MODULES):
            with self.subTest(module=m):
                cache = self.make_cache(f"case{i}")
                path = module_path(cache, m)
                os.remove(path)
                os.symlink(host, path)
                self.assertRefused(cache, token(m))

    def test_module_that_is_not_a_regular_file_is_refused(self):
        for i, m in enumerate(MODULES):
            with self.subTest(module=m):
                cache = self.make_cache(f"case{i}")
                path = module_path(cache, m)
                os.remove(path)
                os.mkdir(path)
                self.assertRefused(cache, token(m))


# ---------------------------------------------------------------------------
# Failed writes (requirement 13.9): the failure is seen, the previous archive survives
# ---------------------------------------------------------------------------

class WriteFailureTests(InitramfsCase):
    def assertWriteFailed(self, cache, before, proc, tool):
        self.assertEqual(proc.returncode, 1, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
        self.assertErrorLine(proc.stderr)
        self.assertIn(tool, proc.stderr)
        self.assertEqual(read_bytes(os.path.join(cache, "initramfs.gz")), PREVIOUS)
        self.assertOnlyChanged(before, snapshot(cache), {"dl"})
        self.assertNoLeftovers(cache)

    def test_cpio_failure_is_detected(self):
        # Compressible content: cpio's output is far over the limit, but the truncated archive is tiny after gzip,
        # so only the status of cpio can reveal the failure.
        limit = 65536
        cache = self.make_cache("cache", init=b"I" * 20000, payload=compressible_payload)
        before = snapshot(cache)
        proc = self.run_script(["--cache", cache], fsize_limit=limit)
        self.assertWriteFailed(cache, before, proc, "cpio")

    def test_gzip_failure_is_detected(self):
        # Incompressible init and tiny modules: the gzip output is larger than the cpio archive, so a size limit
        # equal to the cpio size lets cpio finish and makes the write of initramfs.gz.new fail.
        init = random.Random(0x1217).randbytes(16_000_000)
        probe = self.make_cache("probe", init=init, payload=tiny_payload)
        proc = self.run_script(["--cache", probe])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        archive = os.path.join(probe, "initramfs.gz")
        cpio_size = len(read_archive(archive)["data"])
        gzip_size = os.path.getsize(archive)
        self.assertGreater(gzip_size, cpio_size, "test setup: gzip output must exceed the cpio archive")

        cache = self.make_cache("cache", init=init, payload=tiny_payload)
        before = snapshot(cache)
        proc = self.run_script(["--cache", cache], fsize_limit=cpio_size)
        self.assertWriteFailed(cache, before, proc, "gzip")


# ---------------------------------------------------------------------------
# PATH isolation (requirement 2.10)
# ---------------------------------------------------------------------------

class PathTests(InitramfsCase):
    def test_fake_tools_first_on_path_are_never_run(self):
        baseline_cache = self.make_cache("baseline")
        proc = self.run_script(["--cache", baseline_cache])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        baseline = read_archive(os.path.join(baseline_cache, "initramfs.gz"))

        fakebin = os.path.join(self.tmp, "fakebin")
        log = os.path.join(self.tmp, "fake-ran.log")
        for name in FAKE_TOOLS:
            write_file(os.path.join(fakebin, name),
                       f"#!/bin/sh\necho {name} >> {shlex.quote(log)}\nexit 97\n".encode(), 0o755)

        cache = self.make_cache("cache")
        proc = self.run_script(["--cache", cache], path=fakebin + ":" + SYSTEM_PATH)
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
        self.assertFalse(os.path.exists(log), "a fake tool ran: " + (read_bytes(log).decode() if os.path.exists(log) else ""))
        archive = read_archive(os.path.join(cache, "initramfs.gz"))
        self.assertEqual(archive["names"], EXPECTED_NAMES)
        self.assertEqual(archive["names"], baseline["names"])
        self.assertEqual(archive["modes"], baseline["modes"])
        self.assertNoLeftovers(cache)


# ---------------------------------------------------------------------------
# Options (requirement 1.9 to 1.12)
# ---------------------------------------------------------------------------

class OptionTests(InitramfsCase):
    def test_option_errors_exit_2_and_change_nothing(self):
        cache = self.make_cache("cache")
        copy = self.script_copy()
        cases = (
            ("unknown option", ["--bogus"]),
            ("unknown short option", ["-h"]),
            ("unknown option after a valid cache", ["--cache", cache, "--bogus"]),
            ("positional argument", ["--cache", cache, "extra"]),
            ("cache without a value", ["--cache"]),
            ("cache with an empty value", ["--cache", ""]),
            ("second cache without a value", ["--cache", cache, "--cache"]),
        )
        for label, args in cases:
            with self.subTest(label):
                before = (snapshot(cache), snapshot(os.path.dirname(copy)))
                proc = self.run_script(args, script=copy)
                self.assertEqual(proc.returncode, 2, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
                self.assertEqual(proc.stdout, "")
                self.assertErrorLine(proc.stderr)
                self.assertEqual((snapshot(cache), snapshot(os.path.dirname(copy))), before)

    def test_help_prints_usage_exits_0_and_changes_nothing(self):
        cache = self.make_cache("cache")
        copy = self.script_copy()
        for label, args in (("alone", ["--help"]), ("after cache", ["--cache", cache, "--help"])):
            with self.subTest(label):
                before = (snapshot(cache), snapshot(os.path.dirname(copy)))
                proc = self.run_script(args, script=copy)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertTrue(proc.stdout.startswith("usage: " + PROG), proc.stdout)
                self.assertEqual(proc.stderr, "")
                self.assertEqual((snapshot(cache), snapshot(os.path.dirname(copy))), before)


# ---------------------------------------------------------------------------
# Security_Rule_Register (requirement 22.8 to 22.10)
# ---------------------------------------------------------------------------

SECURITY_RULES = [
    # 13.2: an Init_Binary that is a symlink must be refused, or a host file could be copied into the archive.
    {
        "criteria": "13.2",
        "tests": ["test_symlinked_init_is_refused"],
        "file": "image/build-initramfs.sh",
        "old": 'if [ -L "$INIT" ]; then',
        "new": "if false; then",
    },
    # 13.5: a module that is a symlink must be refused.
    {
        "criteria": "13.5",
        "tests": ["test_symlinked_module_is_refused"],
        "file": "image/build-initramfs.sh",
        "old": 'if [ -L "$lm_found" ]; then',
        "new": "if false; then",
    },
    # 13.5: a module found more than once must be refused, not resolved to the first copy.
    {
        "criteria": "13.5",
        "tests": ["test_duplicated_module_is_refused"],
        "file": "image/build-initramfs.sh",
        "old": '*"$NL"*) die "module $1: more than one $lm_name below $VIRT_DIR" ;;',
        "new": '*"$NL"*) lm_found=${lm_found%%"$NL"*} ;;',
    },
    # 13.9: a failure of cpio (the first stage) must end the run, not pass on a truncated archive.
    {
        "criteria": "13.9",
        "tests": ["test_cpio_failure_is_detected"],
        "file": "image/build-initramfs.sh",
        "old": 'fail_tool "cpio failed (status $rc)"',
        "new": ":",
    },
    # 13.9: a failed write of initramfs.gz.new must end the run and keep the previous archive.
    {
        "criteria": "13.9",
        "tests": ["test_gzip_failure_is_detected"],
        "file": "image/build-initramfs.sh",
        "old": 'fail_tool "gzip failed (status $rc)"',
        "new": ":",
    },
]


class RegisterTests(InitramfsCase):
    def test_register_entries_are_well_formed(self):
        own_tests = {}
        for obj in globals().values():
            if isinstance(obj, type) and issubclass(obj, unittest.TestCase):
                for name in vars(obj):
                    if name.startswith("test_"):
                        own_tests.setdefault(name, []).append(obj.__name__)
        for name, owners in own_tests.items():
            self.assertEqual(len(owners), 1, f"test name is not unique in this module: {name} in {owners}")

        keys = {"criteria", "tests", "file", "old", "new"}
        for entry in SECURITY_RULES:
            with self.subTest(criteria=entry.get("criteria"), old=entry.get("old")):
                self.assertEqual(set(entry), keys)
                self.assertTrue(entry["tests"])
                for name in entry["tests"]:
                    self.assertIn(name, own_tests)
                self.assertNotEqual(entry["old"], entry["new"])
                text = read_bytes(os.path.join(REPO_ROOT, entry["file"])).decode()
                self.assertEqual(text.count(entry["old"]), 1)
        self.assertTrue({"13.2", "13.5", "13.9"} <= {e["criteria"] for e in SECURITY_RULES})


if __name__ == "__main__":
    unittest.main()
