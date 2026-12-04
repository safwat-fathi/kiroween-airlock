"""Offline tests for image/fetch-pnpm.sh (the Pnpm_Fetcher).

Covers requirements 3.9, 18.3 to 18.7 and 18.9, 21.15, 22.6 and 22.8. Every test runs the real
script with /bin/sh in a subprocess against a Temp_Dir cache, a synthetic PINS file and a tarball
that the test builds with tarfile and gzip. Nothing real is pinned here: the version, the
minirootfs name and every digest are made up or computed at run time.

The script does not use the Alpine_Module, so this file does not import it. Network access is cut
three ways: the test process refuses socket connections, the subprocess environment sends curl's
HTTPS traffic to a loopback proxy that refuses every CONNECT, and that proxy records what it was
asked, so a test can show that no download was started (or that exactly one was).

Known limits. A successful fresh download cannot be served offline, because it would need a TLS
server that curl trusts, so that branch belongs to the Conditional_Verification. A tar archive
cannot hold a socket, so there is no socket-member test.
"""
import gzip
import hashlib
import io
import os
import shutil
import socket
import stat
import subprocess
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "fetch-pnpm.sh")
PROG = "fetch-pnpm.sh"
SH = "/bin/sh"
REQUIRED_TOOLS = (
    SH, "/usr/bin/od", "/usr/bin/tar", "/usr/bin/openssl", "/usr/bin/curl",
    "/usr/bin/find", "/bin/mkdir", "/bin/rm", "/bin/mv", "/bin/chmod",
)

# Synthetic pins. None of these is a value that the real PINS file holds.
KEYS = ("ALPINE_BRANCH", "MINIROOTFS", "MINIROOTFS_SHA256", "PNPM_VERSION", "PNPM_SHA256")
BRANCH = "v9.9"
MINIROOTFS = "alpine-minirootfs-9.9.4-aarch64.tar.gz"
MINIROOTFS_SHA = hashlib.sha256(b"synthetic minirootfs").hexdigest()
VERSION = "7.6.5"
DL_NAME = "pnpm-v%s-linux-arm64-musl.tar.gz" % VERSION
# The fake pnpm writes this file if anything ever runs it.
MARKER_ENV = "FETCH_PNPM_TEST_MARKER"


# ---------------------------------------------------------------------------
# Tarball builders
# ---------------------------------------------------------------------------

_KINDS = {
    "dir": tarfile.DIRTYPE, "symlink": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE,
    "fifo": tarfile.FIFOTYPE, "chr": tarfile.CHRTYPE, "blk": tarfile.BLKTYPE,
}


def make_tar_gz(members):
    """Build deterministic .tar.gz bytes from member dicts (name, kind, mode, data, linkname)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        for m in members:
            info = tarfile.TarInfo(m["name"])
            info.mtime = 0
            info.mode = m.get("mode", 0o644)
            kind = m.get("kind", "file")
            if kind == "file":
                data = m.get("data", b"")
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
                continue
            info.type = _KINDS[kind]
            info.linkname = m.get("linkname", "")
            info.devmajor, info.devminor = 1, 3
            tf.addfile(info)
    return gzip.compress(raw.getvalue(), mtime=0)


def f(name, data=b"x\n", mode=0o644):
    return {"name": name, "kind": "file", "data": data, "mode": mode}


def d(name):
    return {"name": name, "kind": "dir", "mode": 0o755}


def link(kind, name, target):
    """A symlink or hardlink member."""
    return {"name": name, "kind": kind, "linkname": target, "mode": 0o755}


def special(name, kind):
    """A fifo, chr or blk member."""
    return {"name": name, "kind": kind, "mode": 0o644}


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


PNPM_BODY = ('#!/bin/sh\n: > "$%s"\n' % MARKER_ENV).encode()
GOOD = [f("pnpm", PNPM_BODY, 0o755), d("dist"), f("dist/index.js", b"console.log(1)\n")]
GOOD_TAR = make_tar_gz(GOOD)
GOOD_SHA = sha256_hex(GOOD_TAR)
OTHER_TAR = make_tar_gz(GOOD + [f("extra.txt", b"other\n")])


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------

def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def write_bytes(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


def force_rmtree(path):
    """Remove a tree whose directories a test (or a tarball) made read-only. Never follows links."""
    if os.path.isdir(path) and not os.path.islink(path):
        os.chmod(path, 0o700)
        for name in os.listdir(path):
            force_rmtree(os.path.join(path, name))
        os.rmdir(path)
    elif os.path.lexists(path):
        os.unlink(path)


def snapshot(path):
    """Everything below path as {relative path: (kind, mode, payload)}. None when path is absent."""
    if not os.path.lexists(path):
        return None
    if os.path.islink(path):
        return {".": ("link", 0, os.readlink(path))}
    out = {}
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            full = os.path.join(root, name)
            st = os.lstat(full)
            rel = os.path.relpath(full, path)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", 0, os.readlink(full))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir", stat.S_IMODE(st.st_mode), None)
            elif stat.S_ISREG(st.st_mode):
                out[rel] = ("file", stat.S_IMODE(st.st_mode), read_bytes(full))
            else:
                out[rel] = ("other", stat.S_IFMT(st.st_mode), None)
    return out


def leftovers(cache):
    """Paths below cache that a finished run must not leave: .part, .new, .old and go.mod temps."""
    found = []
    for root, dirs, files in os.walk(cache):
        for name in dirs + files:
            if name.endswith((".part", ".new", ".old")) or name.startswith("go.mod."):
                found.append(os.path.join(root, name))
    return sorted(found)


def is_owner_exec_file(path):
    return (os.path.isfile(path) and not os.path.islink(path)
            and bool(os.stat(path).st_mode & stat.S_IXUSR))


class LoopbackProxy:
    """A fake HTTPS proxy on 127.0.0.1 that refuses every request and records the request lines."""

    def __init__(self):
        self.requests = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.05)
        self.url = "http://127.0.0.1:%d" % self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                data = b""
                try:
                    while b"\r\n\r\n" not in data and len(data) < 8192:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    self.requests.append(data.split(b"\r\n")[0].decode("latin-1"))
                    conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n"
                                 b"Connection: close\r\n\r\n")
                except OSError:
                    pass

    def close(self):
        self._stop.set()
        self._thread.join()
        self._sock.close()


# ---------------------------------------------------------------------------
# PINS builders
# ---------------------------------------------------------------------------

BASE_VALUES = {
    "ALPINE_BRANCH": BRANCH,
    "MINIROOTFS": MINIROOTFS,
    "MINIROOTFS_SHA256": MINIROOTFS_SHA,
    "PNPM_VERSION": VERSION,
    "PNPM_SHA256": GOOD_SHA,
}


def base_lines(**override):
    """The five KEY=VALUE lines in canonical order, with some values replaced."""
    values = dict(BASE_VALUES)
    values.update(override)
    return ["%s=%s" % (key, values[key]) for key in KEYS]


def join(lines, tail=b"\n"):
    return "\n".join(lines).encode("utf-8") + tail


def pins_bytes(version=VERSION, sha=GOOD_SHA):
    return join(base_lines(PNPM_VERSION=version, PNPM_SHA256=sha))


# ---------------------------------------------------------------------------
# Hermetic base class
# ---------------------------------------------------------------------------

class PnpmTestCase(unittest.TestCase):
    """Temp_Dir, loopback proxy, no sockets, and HOME and AIRLOCK_* below the Temp_Dir."""

    def setUp(self):
        for tool in REQUIRED_TOOLS:
            if not os.access(tool, os.X_OK):
                self.fail("required tool is missing: %s" % tool)
        if not os.path.isfile(SCRIPT):
            self.fail("required script is missing: %s" % SCRIPT)
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="fetch-pnpm-test-"))
        self.addCleanup(force_rmtree, self.root)
        self.cache = os.path.join(self.root, "cache")
        self.pins = os.path.join(self.root, "PINS")
        self.home = os.path.join(self.root, "home")
        self.scratch = os.path.join(self.root, "tmp")
        self.marker = os.path.join(self.root, "EXECUTED")
        os.mkdir(self.home)
        os.mkdir(self.scratch)
        self.proxy = LoopbackProxy()
        self.addCleanup(self.proxy.close)
        refuse = mock.Mock(side_effect=OSError("network access is not allowed in tests"))
        for target in ("connect", "connect_ex"):
            self._patch(mock.patch.object(socket.socket, target, refuse))
        self._patch(mock.patch("socket.create_connection", refuse))
        self._patch(mock.patch.dict(os.environ, {
            "HOME": self.home,
            "AIRLOCK_STATE": os.path.join(self.root, "state"),
            "AIRLOCK_HOME": os.path.join(self.root, "airlock-home"),
            "AIRLOCK_CACHE": os.path.join(self.root, "airlock-cache"),
        }))

    def _patch(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def env(self):
        proxy = self.proxy.url
        return {
            "PATH": "/usr/bin:/bin", "HOME": self.home, "CURL_HOME": self.home,
            "TMPDIR": self.scratch, MARKER_ENV: self.marker,
            "AIRLOCK_STATE": os.environ["AIRLOCK_STATE"],
            "AIRLOCK_HOME": os.environ["AIRLOCK_HOME"],
            "AIRLOCK_CACHE": os.environ["AIRLOCK_CACHE"],
            "https_proxy": proxy, "HTTPS_PROXY": proxy, "all_proxy": proxy, "ALL_PROXY": proxy,
        }

    def run_fetch(self, args=None, script=SCRIPT, cwd=None):
        if args is None:
            args = ["--cache", self.cache, "--pins", self.pins]
        return subprocess.run(
            [SH, script] + list(args), cwd=cwd or self.root, env=self.env(),
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=60)

    # -- fixtures ----------------------------------------------------------

    def dl_dir(self):
        return os.path.join(self.cache, "dl")

    def pnpm_dir(self):
        return os.path.join(self.cache, "pnpm")

    def seed(self, data, name=DL_NAME):
        """Put data into dl/ at name, as if an earlier run had downloaded it."""
        os.makedirs(self.dl_dir(), exist_ok=True)
        path = os.path.join(self.dl_dir(), name)
        write_bytes(path, data)
        return path

    def write_pins(self, sha=GOOD_SHA, version=VERSION):
        write_bytes(self.pins, pins_bytes(version, sha))

    def seed_valid(self, members=None):
        """Write a PINS file that pins the tarball's digest and seed dl/ with the tarball."""
        tar = GOOD_TAR if members is None else make_tar_gz(members)
        self.write_pins(sha=sha256_hex(tar))
        return self.seed(tar)

    def reset(self):
        """Start the next sub-case from an empty cache, no PINS, no marker and no proxy history."""
        force_rmtree(self.cache)
        for path in (self.pins, self.marker):
            force_rmtree(path)
        self.proxy.requests.clear()

    def existing_pnpm(self):
        """Create a previous pnpm/ tree and return its snapshot."""
        old = self.pnpm_dir()
        os.makedirs(os.path.join(old, "lib"))
        write_bytes(os.path.join(old, "pnpm"), b"OLD\n")
        os.chmod(os.path.join(old, "pnpm"), 0o755)
        write_bytes(os.path.join(old, "lib", "stale.js"), b"stale\n")
        return snapshot(old)

    def variant_script(self, old, new):
        """Write a copy of the script with one exact text replaced (fault injection)."""
        text = read_bytes(SCRIPT).decode("utf-8")
        self.assertEqual(text.count(old), 1, "text to patch is not in the script once: %r" % old)
        path = os.path.join(self.root, "variant", PROG)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        write_bytes(path, text.replace(old, new).encode("utf-8"))
        return path

    # -- assertions --------------------------------------------------------

    def assert_failed(self, result, code, needle="", single=False):
        lines = [line for line in result.stderr.splitlines() if line.strip()]
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertTrue(lines, "no error line on standard error")
        self.assertTrue(lines[-1].startswith(PROG + ":"), lines[-1])
        self.assertNotIn("Traceback", result.stderr)
        if single:
            self.assertEqual(len(lines), 1, result.stderr)
        if needle:
            self.assertIn(needle, result.stderr)

    def assert_unpacked(self, result):
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))
        self.assertTrue(is_owner_exec_file(os.path.join(self.pnpm_dir(), "pnpm")))
        self.assertEqual(leftovers(self.cache), [])
        self.assertEqual(self.proxy.requests, [])
        self.assertFalse(os.path.exists(self.marker), "a file from the tarball was executed")

    def assert_no_download(self):
        self.assertEqual(self.proxy.requests, [], "the script tried to download")

    def accept(self, members):
        """Positive control: a tarball with these members unpacks into pnpm/."""
        self.reset()
        self.seed_valid(members)
        result = self.run_fetch()
        self.assert_unpacked(result)
        return result

    def refuse_tar(self, tar, needle=""):
        """The tarball's digest matches its pin, but the script must still refuse it."""
        self.reset()
        old = self.existing_pnpm()
        self.write_pins(sha=sha256_hex(tar))
        self.seed(tar)
        result = self.run_fetch()
        self.assert_failed(result, 1, needle)
        self.assertEqual(snapshot(self.pnpm_dir()), old, "the existing pnpm/ changed")
        self.assertFalse(os.path.lexists(os.path.join(self.cache, "pnpm.new")))
        self.assertEqual(leftovers(self.cache), [])
        self.assert_no_download()
        self.assertFalse(os.path.exists(self.marker), "a file from the tarball was executed")
        return result

    def refuse(self, members, needle=""):
        return self.refuse_tar(make_tar_gz(members), needle)


# ---------------------------------------------------------------------------
# Positive controls: a matching digest unpacks (18.3, 18.5, 18.7, 18.8)
# ---------------------------------------------------------------------------

class UnpackTests(PnpmTestCase):
    def test_matching_digest_unpacks_into_pnpm_dir(self):
        tar_path = self.seed_valid()
        result = self.run_fetch()
        self.assert_unpacked(result)
        pnpm = self.pnpm_dir()
        self.assertEqual(read_bytes(os.path.join(pnpm, "pnpm")), PNPM_BODY)
        self.assertEqual(read_bytes(os.path.join(pnpm, "dist", "index.js")), b"console.log(1)\n")
        self.assertEqual(read_bytes(os.path.join(self.cache, "go.mod")), b"module cache\n")
        self.assertEqual(read_bytes(tar_path), GOOD_TAR, "the cached tarball changed")
        self.assertEqual(sorted(os.listdir(self.cache)), ["dl", "go.mod", "pnpm"])
        self.assertEqual(os.listdir(self.dl_dir()), [DL_NAME])

    def test_hard_links_in_the_tarball_are_kept(self):
        members = GOOD + [
            link("hardlink", "pnpm-copy", "pnpm"),
            f("dist/a.js", b"a\n"),
            link("hardlink", "dist/b.js", "dist/a.js"),
        ]
        self.accept(members)
        pnpm = self.pnpm_dir()
        for first, second in (("pnpm", "pnpm-copy"), ("dist/a.js", "dist/b.js")):
            one = os.stat(os.path.join(pnpm, first))
            two = os.stat(os.path.join(pnpm, second))
            self.assertEqual(one.st_ino, two.st_ino, "%s and %s are not linked" % (first, second))
            self.assertEqual(one.st_nlink, 2)

    def test_existing_pnpm_is_replaced_by_the_new_tree(self):
        self.reset()
        self.existing_pnpm()
        self.seed_valid()
        result = self.run_fetch()
        self.assert_unpacked(result)
        self.assertFalse(os.path.exists(os.path.join(self.pnpm_dir(), "lib")))
        self.assertEqual(read_bytes(os.path.join(self.pnpm_dir(), "pnpm")), PNPM_BODY)
        self.assertEqual(sorted(os.listdir(self.cache)), ["dl", "go.mod", "pnpm"])

    def test_cached_tarball_is_hashed_on_every_run(self):
        path = self.seed_valid()
        self.assert_unpacked(self.run_fetch())
        first = snapshot(self.pnpm_dir())
        self.assert_unpacked(self.run_fetch())
        self.assertEqual(snapshot(self.pnpm_dir()), first)
        write_bytes(path, GOOD_TAR[:-1] + bytes([GOOD_TAR[-1] ^ 0xFF]))
        result = self.run_fetch()
        self.assert_failed(result, 1, "SHA-256 mismatch")
        self.assertEqual(snapshot(self.pnpm_dir()), first, "pnpm/ changed after a mismatch")
        self.assert_no_download()


# ---------------------------------------------------------------------------
# Digest check (18.2, 18.3, 18.4)
# ---------------------------------------------------------------------------

def flip(data, index):
    return data[:index] + bytes([data[index] ^ 0xFF]) + data[index + 1:]


class DigestTests(PnpmTestCase):
    def test_cached_tarball_digest_mismatch_is_rejected(self):
        self.accept(GOOD)  # positive control: the genuine tarball passes the same path
        self.reset()
        old = self.existing_pnpm()
        self.write_pins(sha=GOOD_SHA)
        path = self.seed(OTHER_TAR)
        result = self.run_fetch()
        self.assert_failed(result, 1, DL_NAME, single=True)
        self.assertIn("SHA-256 mismatch", result.stderr)
        self.assertIn(GOOD_SHA, result.stderr)
        self.assertIn(sha256_hex(OTHER_TAR), result.stderr)
        self.assertFalse(os.path.lexists(path), "the mismatching file was not removed")
        self.assertEqual(snapshot(self.pnpm_dir()), old, "pnpm/ changed after a mismatch")
        self.assertEqual(leftovers(self.cache), [])
        self.assert_no_download()

    def test_every_corruption_of_a_cached_tarball_is_rejected(self):
        self.accept(GOOD)  # positive control
        corrupt = {
            "first byte flipped": flip(GOOD_TAR, 0),
            "middle byte flipped": flip(GOOD_TAR, len(GOOD_TAR) // 2),
            "last byte flipped": flip(GOOD_TAR, len(GOOD_TAR) - 1),
            "one byte cut off": GOOD_TAR[:-1],
            "one byte appended": GOOD_TAR + b"\x00",
            "empty file": b"",
        }
        for label, blob in corrupt.items():
            with self.subTest(label):
                self.reset()
                self.write_pins(sha=GOOD_SHA)
                path = self.seed(blob)
                result = self.run_fetch()
                self.assert_failed(result, 1, DL_NAME)
                self.assertFalse(os.path.lexists(path), "the corrupt file was not removed")
                self.assertFalse(os.path.lexists(self.pnpm_dir()), "something was unpacked")
                self.assertEqual(leftovers(self.cache), [])
                self.assert_no_download()

    def test_cached_tarball_that_is_not_a_regular_file_is_refused(self):
        outside = os.path.join(self.root, "elsewhere.tar.gz")
        write_bytes(outside, GOOD_TAR)
        for label in ("directory", "symlink to a genuine tarball"):
            with self.subTest(label):
                self.reset()
                self.write_pins(sha=GOOD_SHA)
                os.makedirs(self.dl_dir())
                final = os.path.join(self.dl_dir(), DL_NAME)
                if label == "directory":
                    os.mkdir(final)
                else:
                    os.symlink(outside, final)
                result = self.run_fetch()
                self.assert_failed(result, 1, "is not a regular file")
                self.assertFalse(os.path.lexists(self.pnpm_dir()))
                self.assertEqual(read_bytes(outside), GOOD_TAR)
                self.assert_no_download()

    def test_missing_tarball_starts_exactly_one_download_from_github(self):
        self.reset()
        old = self.existing_pnpm()
        self.write_pins(sha=GOOD_SHA)
        result = self.run_fetch()
        self.assert_failed(result, 1, "curl failed with status")
        self.assertEqual(len(self.proxy.requests), 1, self.proxy.requests)
        self.assertTrue(self.proxy.requests[0].startswith("CONNECT github.com:443 "))
        self.assertEqual(os.listdir(self.dl_dir()), [])
        self.assertEqual(snapshot(self.pnpm_dir()), old)
        self.assertEqual(leftovers(self.cache), [])


# ---------------------------------------------------------------------------
# Tarball contents (18.5, 18.6, 18.8)
# ---------------------------------------------------------------------------

SPECIAL_ENTRY = "symlink, device, FIFO or socket"
EXEC_BIT = "owner execute bit"


class TarballTests(PnpmTestCase):
    def test_tarball_with_symlink_is_refused(self):
        self.accept(GOOD)  # positive control: the same tree without a link
        cases = {
            "relative symlink": GOOD + [link("symlink", "dist/alias.js", "index.js")],
            "absolute target": GOOD + [link("symlink", "dist/etc", "/etc")],
            "dangling target": GOOD + [link("symlink", "dist/none", "no-such-file")],
            "pnpm itself is a symlink": [link("symlink", "pnpm", "dist/index.js")] + GOOD[1:],
        }
        for label, members in cases.items():
            with self.subTest(label):
                self.refuse(members, SPECIAL_ENTRY)

    def test_tarball_with_fifo_is_refused(self):
        self.accept(GOOD)  # positive control
        self.refuse(GOOD + [special("jobs.fifo", "fifo")], SPECIAL_ENTRY)

    def test_tarball_with_device_member_is_refused(self):
        self.accept(GOOD)  # positive control
        for kind in ("chr", "blk"):
            with self.subTest(kind):
                # Without root, tar cannot create the node and fails; with root, find sees it.
                result = self.refuse(GOOD + [special("dev0", kind)])
                self.assertTrue(
                    "tar could not unpack" in result.stderr or SPECIAL_ENTRY in result.stderr,
                    result.stderr)

    def test_pnpm_without_owner_execute_bit_is_refused(self):
        for mode in (0o700, 0o755, 0o500):
            with self.subTest("accepted mode %o" % mode):
                self.accept([f("pnpm", PNPM_BODY, mode)] + GOOD[1:])
        for mode in (0o644, 0o600, 0o444, 0o055):
            with self.subTest("refused mode %o" % mode):
                self.refuse([f("pnpm", PNPM_BODY, mode)] + GOOD[1:], EXEC_BIT)

    def test_tarball_without_regular_pnpm_is_refused(self):
        self.accept(GOOD)  # positive control
        cases = {
            "no pnpm member": GOOD[1:],
            "pnpm is a directory": [d("pnpm"), f("pnpm/inner", PNPM_BODY, 0o755)] + GOOD[1:],
            "pnpm only below a subdirectory": [d("pkg"), f("pkg/pnpm", PNPM_BODY, 0o755)],
        }
        for label, members in cases.items():
            with self.subTest(label):
                self.refuse(members, EXEC_BIT)

    def test_tarball_with_matching_digest_that_tar_cannot_read_is_refused(self):
        self.accept(GOOD)  # positive control
        cases = {
            "not gzip": (b"not a tarball\n", "tar could not unpack"),
            "truncated gzip": (GOOD_TAR[: len(GOOD_TAR) // 2], "tar could not unpack"),
            "empty gzip stream": (gzip.compress(b"", mtime=0), EXEC_BIT),
        }
        for label, (blob, needle) in cases.items():
            with self.subTest(label):
                self.refuse_tar(blob, needle)

    def test_path_escaping_members_never_leave_the_unpack_directory(self):
        outside = os.path.join(self.root, "outside")
        os.mkdir(outside)
        sentinel = os.path.join(outside, "sentinel")
        write_bytes(sentinel, b"host file\n")
        # The unpack directory is cache/pnpm.new, so ../../outside is the directory above.
        for label, name in (("one level up", "../dropped"),
                            ("two levels up", "../../outside/dropped")):
            with self.subTest(label):
                self.refuse(GOOD + [f(name, b"planted\n")])
                self.assertFalse(os.path.lexists(os.path.join(self.cache, "dropped")))
                self.assertEqual(os.listdir(outside), ["sentinel"])
        for label, target in (("absolute", sentinel), ("relative", "../../outside/sentinel")):
            with self.subTest("hard link to a file outside, %s" % label):
                self.refuse(GOOD + [link("hardlink", "evil", target)])
                self.assertEqual(os.stat(sentinel).st_nlink, 1)
                self.assertEqual(read_bytes(sentinel), b"host file\n")
        with self.subTest("absolute member name"):
            # tar without -P strips the leading slash, so the file lands inside the unpack dir.
            absolute = os.path.join(outside, "abs-dropped")
            self.reset()
            self.seed_valid(GOOD + [f(absolute, b"planted\n")])
            self.run_fetch()
            self.assertEqual(os.listdir(outside), ["sentinel"])
        self.assertEqual(read_bytes(sentinel), b"host file\n")


# ---------------------------------------------------------------------------
# PINS grammar (3.9: requirement 3 criteria 1 to 3, 5 and 6)
# ---------------------------------------------------------------------------

def valid_pins_cases():
    """(label, PINS bytes, PNPM_VERSION that the text pins). Every one must be accepted."""
    base = base_lines()
    pad = 4096 - len(join(base))
    longest = join(base + ["#" + "x" * (pad - 2)])
    assert len(longest) == 4096
    other_branch = base_lines(ALPINE_BRANCH="v10.2",
                              MINIROOTFS="alpine-minirootfs-10.2.0-aarch64.tar.gz")
    return [
        ("canonical order", join(base), VERSION),
        ("reverse order", join(base[::-1]), VERSION),
        ("comments and blank lines",
         join(["# header", "", base[0], "", "# between = x # y", base[1], *base[2:], "", "# end"]), VERSION),
        ("non-ASCII comment is valid UTF-8", join(["# caf\u00e9 \u20ac \U0001F600 \U0010FFFF", *base]), VERSION),
        ("exactly 4096 bytes", longest, VERSION),
        ("multi-digit version", join(base_lines(PNPM_VERSION="10.20.30")), "10.20.30"),
        ("leading zeros are digits", join(base_lines(PNPM_VERSION="01.002.3")), "01.002.3"),
        ("two-digit branch and minirootfs", join(other_branch), VERSION),
        ("hash with digits and letters", join(base_lines(MINIROOTFS_SHA256="0123456789abcdef" * 4)), VERSION),
    ]


def _bad_value(key):
    return "bad value for %s" % key


def _utf8_cases(ok):
    cases = []
    for label, raw in (
        ("byte 0xFF", b"\xff"), ("stray continuation byte", b"\x80"),
        ("overlong 0xC0 0x80", b"\xc0\x80"), ("surrogate U+D800", b"\xed\xa0\x80"),
        ("above U+10FFFF", b"\xf4\x90\x80\x80"), ("truncated sequence", b"\xe2\x82"),
    ):
        cases.append(("invalid UTF-8: " + label, b"# " + raw + b"\n" + ok, "not valid UTF-8"))
    cases.append(("invalid UTF-8: cut off at the end", ok + b"# \xe2\x82", "not valid UTF-8"))
    return cases


def _file_level_cases(base, ok):
    over = 4096 - len(ok)  # a comment of this length plus its newline makes the file 4097 bytes
    return [
        ("empty file", b"", "file is empty"),
        ("no newline at the end", ok[:-1], "does not end with a newline"),
        ("CRLF line ends", ok.replace(b"\n", b"\r\n"), "NUL or CR"),
        ("NUL in a comment", join(["# a\x00b", *base]), "NUL or CR"),
        ("NUL in a value", join(base_lines(PNPM_VERSION=VERSION + "\x00")), "NUL or CR"),
        ("4097 bytes", join(base + ["#" + "x" * (over - 1)]), "larger than 4096 bytes"),
    ] + _utf8_cases(ok)


def _line_level_cases(base):
    mismatch = "does not belong to ALPINE_BRANCH"
    cases = [
        ("line without an equals sign", join([*base, "PNPM_VERSION"]), "line 6: the line is not"),
        ("indented comment", join([" # x", *base]), "line 1: the line is not"),
        ("unknown key", join([*base, "EXTRA=1"]), "unknown key"),
        ("lowercase key", join([*base[:3], "pnpm_version=" + VERSION, base[4]]), "unknown key"),
        ("space before the equals sign",
         join([*base[:3], "PNPM_VERSION =" + VERSION, base[4]]), "unknown key"),
        ("space after the equals sign",
         join(base_lines(PNPM_VERSION=" " + VERSION)), _bad_value("PNPM_VERSION")),
        ("empty value", join(base_lines(PNPM_VERSION="")), _bad_value("PNPM_VERSION")),
    ]
    for label, rootfs in (("branch does not match minirootfs", "9.8.4"),
                          ("branch 9.9 is not 19.9", "19.9.4"),
                          ("branch 9.9 is not 9.99", "9.99.4")):
        name = "alpine-minirootfs-%s-aarch64.tar.gz" % rootfs
        cases.append((label, join(base_lines(MINIROOTFS=name)), mismatch))
    for index, key in enumerate(KEYS):
        without = join(base[:index] + base[index + 1:])
        cases.append(("missing key " + key, without, "missing key " + key))
        again = join(base + [base[index]])
        cases.append(("duplicate key " + key, again, "line 6: key %s appears twice" % key))
    return cases


# Characters that requirement 3 criterion 3 forbids in a value, plus a tab and a non-ASCII letter.
FORBIDDEN_VALUE_CHARS = [" ", "\t", '"', "'", "$", "`", ";", "&", "|", "<", ">", "(", ")",
                         "*", "?", "#", "\\", "\u00e9"]
BAD_VERSIONS = ["7.6", "7.6.5.4", "7.6.x", "v7.6.5", "7..5", "7.6.5-rc1", ".7.6", "7.6.", "7"]
BAD_HASHES = ["ABCDEF0123456789" * 4, "a" * 63, "a" * 65, "g" + "a" * 63, "0x" + "a" * 62, ""]
BAD_BRANCHES = ["9.9", "v9", "v9.", "v.9", "v9.9.1", "V9.9", "vx.y", "v9.x"]
BAD_MINIROOTFS = [
    "alpine-minirootfs-9.9-aarch64.tar.gz", "alpine-minirootfs-9.9.4.1-aarch64.tar.gz",
    "alpine-minirootfs-9.9.4-x86_64.tar.gz", "alpine-minirootfs-9.9.4-aarch64.tgz",
    "minirootfs-9.9.4-aarch64.tar.gz", "alpine-minirootfs-9.9.4-aarch64.tar.gz.sig",
    "alpine-minirootfs-x.9.4-aarch64.tar.gz",
]


def _value_level_cases():
    cases = []
    for ch in FORBIDDEN_VALUE_CHARS:
        cases.append(("forbidden character %r in PNPM_VERSION" % ch,
                      join(base_lines(PNPM_VERSION=VERSION + ch)), _bad_value("PNPM_VERSION")))
    cases += [
        ("shell metacharacter in MINIROOTFS", join(base_lines(MINIROOTFS=MINIROOTFS + ";x")),
         _bad_value("MINIROOTFS")),
        ("shell metacharacter in ALPINE_BRANCH", join(base_lines(ALPINE_BRANCH="v9$9")),
         _bad_value("ALPINE_BRANCH")),
        ("glob characters as a hash", join(base_lines(PNPM_SHA256="*" * 64)), _bad_value("PNPM_SHA256")),
        ("glob characters as a hash (?)", join(base_lines(MINIROOTFS_SHA256="?" * 64)),
         _bad_value("MINIROOTFS_SHA256")),
    ]
    for key, values in (("PNPM_VERSION", BAD_VERSIONS), ("PNPM_SHA256", BAD_HASHES),
                        ("MINIROOTFS_SHA256", BAD_HASHES), ("ALPINE_BRANCH", BAD_BRANCHES),
                        ("MINIROOTFS", BAD_MINIROOTFS)):
        for value in values:
            cases.append(("%s=%r" % (key, value), join(base_lines(**{key: value})), _bad_value(key)))
    return cases


def invalid_pins_cases():
    """(label, PINS bytes, text that the error must contain). Every one must be rejected."""
    base = base_lines()
    ok = join(base)
    return _file_level_cases(base, ok) + _line_level_cases(base) + _value_level_cases()


class PinsGrammarTests(PnpmTestCase):
    def test_valid_pins_texts_are_accepted(self):
        for label, data, version in valid_pins_cases():
            with self.subTest(label):
                self.reset()
                write_bytes(self.pins, data)
                self.seed(GOOD_TAR, "pnpm-v%s-linux-arm64-musl.tar.gz" % version)
                self.assert_unpacked(self.run_fetch())

    def test_invalid_pins_texts_are_rejected_before_any_download(self):
        self.accept(GOOD)  # positive control: the canonical text passes the same path
        for label, data, needle in invalid_pins_cases():
            with self.subTest(label):
                self.reset()
                write_bytes(self.pins, data)  # no tarball is seeded, so a parse bug would download
                result = self.run_fetch()
                self.assert_failed(result, 1, needle, single=True)
                self.assert_no_download()
                self.assertFalse(os.path.lexists(self.pnpm_dir()))
                self.assertEqual(leftovers(self.cache), [])
                self.assertEqual(os.listdir(self.dl_dir()), [])

    def test_missing_or_non_regular_pins_file_is_rejected(self):
        for label in ("missing", "directory"):
            with self.subTest(label):
                self.reset()
                if label == "directory":
                    os.mkdir(self.pins)
                result = self.run_fetch()
                self.assert_failed(result, 1, "not a regular file", single=True)
                self.assert_no_download()

    def test_pins_values_are_never_evaluated_by_the_shell(self):
        canary = os.path.join(self.root, "CANARY")
        for label, value in (("command substitution", "$(: > %s)" % canary),
                             ("backticks", "`: > %s`" % canary),
                             ("semicolon", "7.6.5; : > %s" % canary)):
            with self.subTest(label):
                self.reset()
                write_bytes(self.pins, join(base_lines(PNPM_VERSION=value)))
                self.assert_failed(self.run_fetch(), 1, _bad_value("PNPM_VERSION"))
                self.assertFalse(os.path.exists(canary), "the shell evaluated a PINS value")
                self.assert_no_download()


# ---------------------------------------------------------------------------
# Options (1.7, 1.9, 1.11, 1.12, 18.9)
# ---------------------------------------------------------------------------

# {cache} and {pins} stand for this test's paths. Each of these must end with Exit_Status 2.
OPTION_ERRORS = [
    ("unknown option", ["--bogus"]),
    ("positional argument", ["pnpm"]),
    ("short help is not an option", ["-h"]),
    ("help with a value", ["--help=1"]),
    ("--cache without a value", ["--cache"]),
    ("--cache followed by an option", ["--cache", "--pins", "{pins}"]),
    ("--cache with an empty value", ["--cache", ""]),
    ("--cache value starting with a dash", ["--cache", "-x"]),
    ("--pins without a value", ["--pins"]),
    ("--pins with an empty value", ["--pins", ""]),
    ("--pins value starting with a dash", ["--pins", "-x"]),
    ("valid options then an unknown one", ["--cache", "{cache}", "--pins", "{pins}", "--bogus"]),
    ("valid options then a positional", ["--cache", "{cache}", "--pins", "{pins}", "extra"]),
    ("--cache given and then an unknown option", ["--cache", "{cache}", "--bogus"]),
]


class OptionTests(PnpmTestCase):
    def expand(self, args):
        return [a.replace("{cache}", self.cache).replace("{pins}", self.pins) for a in args]

    def test_option_errors_end_with_status_2_and_change_nothing(self):
        self.accept(GOOD)  # positive control: valid options run the same script path
        for label, args in OPTION_ERRORS:
            with self.subTest(label + " (cache does not exist)"):
                self.reset()
                self.seed_valid()
                force_rmtree(self.cache)
                result = self.run_fetch(self.expand(args))
                self.assert_failed(result, 2)
                self.assertFalse(os.path.lexists(self.cache), "an option error created the cache")
                self.assert_no_download()
            with self.subTest(label + " (cache exists)"):
                self.reset()
                self.seed_valid()
                before = snapshot(self.cache)
                result = self.run_fetch(self.expand(args))
                self.assert_failed(result, 2)
                self.assertEqual(snapshot(self.cache), before, "an option error changed the cache")
                self.assert_no_download()

    def test_help_prints_usage_and_changes_nothing(self):
        for label, args in (("alone", ["--help"]),
                            ("after valid options", ["--cache", "{cache}", "--pins", "{pins}", "--help"]),
                            ("with a missing pins file", ["--pins", "{root}/no/such/PINS", "--help"])):
            with self.subTest(label):
                self.reset()
                args = [a.replace("{root}", self.root) for a in self.expand(args)]
                result = self.run_fetch(args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.startswith("Usage: " + PROG), result.stdout)
                self.assertEqual(result.stderr, "")
                self.assertFalse(os.path.lexists(self.cache), "--help created the cache")
                self.assert_no_download()

    def test_default_cache_and_pins_are_found_from_the_script_path(self):
        image = os.path.join(self.root, "tree", "image")
        os.makedirs(os.path.join(image, "pins"))
        script = os.path.join(image, PROG)
        write_bytes(script, read_bytes(SCRIPT))
        write_bytes(os.path.join(image, "pins", "PINS"), pins_bytes())
        os.makedirs(os.path.join(image, "cache", "dl"))
        write_bytes(os.path.join(image, "cache", "dl", DL_NAME), GOOD_TAR)
        elsewhere = os.path.join(self.root, "elsewhere")
        os.mkdir(elsewhere)
        for label, args, cwd in (("absolute path, other directory", [script], elsewhere),
                                 ("relative path", [os.path.join("image", PROG)],
                                  os.path.join(self.root, "tree"))):
            with self.subTest(label):
                shutil.rmtree(os.path.join(image, "cache", "pnpm"), ignore_errors=True)
                result = subprocess.run(
                    [SH] + args, cwd=cwd, env=self.env(), stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, timeout=60)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))
                self.assertTrue(is_owner_exec_file(os.path.join(image, "cache", "pnpm", "pnpm")))
                self.assertEqual(os.listdir(elsewhere), [], "the current directory was written to")
                self.assertEqual(leftovers(os.path.join(image, "cache")), [])

    def test_relative_cache_and_pins_paths_and_spaces_in_paths(self):
        self.cache = os.path.join(self.root, "cache dir")
        self.pins = os.path.join(self.root, "pins file")
        self.seed_valid()
        result = self.run_fetch(["--cache", "cache dir", "--pins", "pins file"])
        self.assert_unpacked(result)
        self.assertEqual(read_bytes(os.path.join(self.cache, "go.mod")), b"module cache\n")


# ---------------------------------------------------------------------------
# go.mod, stale paths and interruption (1.5, 1.13, 14.7, 18.7)
# ---------------------------------------------------------------------------

class HousekeepingTests(PnpmTestCase):
    def test_go_mod_is_written_exactly_and_repaired(self):
        wanted = b"module cache\n"
        for label, content in (("absent", None), ("already exact", wanted), ("empty", b""),
                               ("no newline", b"module cache"), ("two newlines", b"module cache\n\n"),
                               ("CRLF", b"module cache\r\n"), ("other module", b"module other\n"),
                               ("extra line", b"module cache\nx"), ("line before", b"x\nmodule cache\n")):
            with self.subTest(label):
                self.reset()
                self.seed_valid()
                if content is not None:
                    write_bytes(os.path.join(self.cache, "go.mod"), content)
                self.assert_unpacked(self.run_fetch())
                self.assertEqual(read_bytes(os.path.join(self.cache, "go.mod")), wanted)

    def test_go_mod_that_is_a_directory_is_refused(self):
        self.seed_valid()
        os.mkdir(os.path.join(self.cache, "go.mod"))
        result = self.run_fetch()
        self.assert_failed(result, 1, "is a directory", single=True)
        self.assertFalse(os.path.lexists(self.pnpm_dir()))
        self.assert_no_download()

    def test_go_mod_symlink_is_replaced_without_writing_through_it(self):
        outside = os.path.join(self.root, "outside")
        for label in ("symlink to a file", "symlink to a directory"):
            with self.subTest(label):
                self.reset()
                force_rmtree(outside)
                self.seed_valid()
                if label == "symlink to a file":
                    write_bytes(outside, b"host file\n")
                else:
                    os.mkdir(outside)
                os.symlink(outside, os.path.join(self.cache, "go.mod"))
                self.assert_unpacked(self.run_fetch())
                go_mod = os.path.join(self.cache, "go.mod")
                self.assertFalse(os.path.islink(go_mod), "go.mod is still a symlink")
                self.assertEqual(read_bytes(go_mod), b"module cache\n")
                if label == "symlink to a file":
                    self.assertEqual(read_bytes(outside), b"host file\n")
                else:
                    self.assertEqual(os.listdir(outside), [], "a file was written outside the cache")

    def test_stale_new_old_and_part_paths_are_removed_at_start(self):
        self.seed_valid()
        os.makedirs(os.path.join(self.cache, "pnpm.new", "half"))
        write_bytes(os.path.join(self.cache, "pnpm.new", "half", "file"), b"partial\n")
        readonly = os.path.join(self.cache, "pnpm.old", "ro")
        os.makedirs(readonly)
        write_bytes(os.path.join(readonly, "file"), b"old\n")
        os.chmod(readonly, 0o555)
        write_bytes(os.path.join(self.dl_dir(), DL_NAME + ".part"), b"half a download")
        self.assert_unpacked(self.run_fetch())
        self.assertEqual(sorted(os.listdir(self.cache)), ["dl", "go.mod", "pnpm"])
        self.assertEqual(os.listdir(self.dl_dir()), [DL_NAME])

    def test_stale_pnpm_new_symlink_is_removed_without_following_it(self):
        outside = os.path.join(self.root, "outside")
        os.mkdir(outside)
        write_bytes(os.path.join(outside, "sentinel"), b"host file\n")
        self.seed_valid()
        os.symlink(outside, os.path.join(self.cache, "pnpm.new"))
        self.assert_unpacked(self.run_fetch())
        self.assertEqual(os.listdir(outside), ["sentinel"])
        self.assertEqual(read_bytes(os.path.join(outside, "sentinel")), b"host file\n")

    def test_signal_between_the_swap_renames_restores_the_previous_pnpm(self):
        # Fault injection: send TERM to the script itself just before the second rename.
        rename = 'if ! /bin/mv "$PNPM_NEW" "$PNPM_DIR"; then'
        script = self.variant_script(rename, "kill -TERM $$\n" + rename)
        old = self.existing_pnpm()
        self.seed_valid()
        result = self.run_fetch(script=script)
        self.assertEqual(result.returncode, 143, result.stderr)
        self.assertEqual(snapshot(self.pnpm_dir()), old, "the previous pnpm/ was not restored")
        self.assertEqual(leftovers(self.cache), [])
        # Control: the unmodified script on the same state completes the swap.
        self.assert_unpacked(self.run_fetch())
        self.assertNotEqual(snapshot(self.pnpm_dir()), old)


# ---------------------------------------------------------------------------
# Source checks for what cannot be exercised offline (18.2, 18.5)
# ---------------------------------------------------------------------------

class SourceTests(unittest.TestCase):
    def setUp(self):
        if not os.path.isfile(SCRIPT):
            self.fail("required script is missing: %s" % SCRIPT)
        self.text = read_bytes(SCRIPT).decode("utf-8")

    def test_download_uses_the_required_curl_flags_and_release_url(self):
        for flag in ("/usr/bin/curl", "--fail", "--silent", "--show-error", "--location",
                     "--proto =https", "--proto-redir =https", "--connect-timeout 30",
                     "--max-time 900", '--output "$DL_PART"'):
            self.assertIn(flag, self.text)
        self.assertIn("https://github.com/pnpm/pnpm/releases/download/"
                      "v${PIN_PNPM_VERSION}/pnpm-linux-arm64-musl.tar.gz", self.text)
        self.assertIn("pnpm-v${PIN_PNPM_VERSION}-linux-arm64-musl.tar.gz", self.text)

    def test_tar_runs_without_the_p_option(self):
        tar_lines = [line for line in self.text.splitlines()
                     if "/usr/bin/tar" in line and not line.lstrip().startswith("#")]
        self.assertEqual(len(tar_lines), 1, tar_lines)
        self.assertIn("/usr/bin/tar -xzf ", tar_lines[0])
        for word in tar_lines[0].split():
            self.assertFalse(word.startswith("-") and "P" in word, "tar is run with -P: " + word)

    def test_openssl_hashes_both_the_cached_file_and_a_fresh_download(self):
        self.assertIn("/usr/bin/openssl dgst -sha256", self.text)
        self.assertIn('sha256_of "$DL_FILE"', self.text)  # a file that is already in dl/
        self.assertIn('sha256_of "$DL_PART"', self.text)  # a fresh download


# ---------------------------------------------------------------------------
# Security rule register (22.8). image/test_mutations.py applies each mutation to a copy of
# image/ and requires at least one named test to fail (task 13.3).
# ---------------------------------------------------------------------------

SECURITY_RULES = [
    {
        "criteria": "18.3",
        "tests": ["test_cached_tarball_digest_mismatch_is_rejected",
                  "test_every_corruption_of_a_cached_tarball_is_rejected"],
        "file": "image/fetch-pnpm.sh",
        "old": 'got=$(sha256_of "$DL_FILE") || fail "cannot compute the SHA-256 of $DL_FILE"',
        "new": "got=$PIN_PNPM_SHA256",  # a cached file is no longer hashed
    },
    {
        "criteria": "18.4",
        "tests": ["test_cached_tarball_digest_mismatch_is_rejected"],
        "file": "image/fetch-pnpm.sh",
        "old": ('fail "SHA-256 mismatch for $DL_FILE: expected $PIN_PNPM_SHA256, '
                'got $got; the file was removed"'),
        "new": ":",  # a mismatch no longer ends the run, so the tarball is unpacked
    },
    {
        "criteria": "18.4",
        "tests": ["test_cached_tarball_digest_mismatch_is_rejected",
                  "test_every_corruption_of_a_cached_tarball_is_rejected"],
        "file": "image/fetch-pnpm.sh",
        "old": '/bin/rm -f "$DL_FILE" || :',
        "new": ":",  # the mismatching file stays in dl/
    },
    {
        "criteria": "18.5",
        "tests": ["test_path_escaping_members_never_leave_the_unpack_directory"],
        "file": "image/fetch-pnpm.sh",
        "old": '/usr/bin/tar -xzf "$DL_FILE"',
        "new": '/usr/bin/tar -xzPf "$DL_FILE"',  # absolute and .. names are honoured
    },
    {
        "criteria": "18.6",
        "tests": ["test_tarball_with_symlink_is_refused", "test_tarball_with_fifo_is_refused"],
        "file": "image/fetch-pnpm.sh",
        "old": "! -type f ! -type d -print",
        "new": "-name no-such-entry -print",  # symlinks, FIFOs and devices are no longer found
    },
    {
        "criteria": "18.6",
        "tests": ["test_pnpm_without_owner_execute_bit_is_refused"],
        "file": "image/fetch-pnpm.sh",
        "old": "-type f -perm -0100 -print",
        "new": "-type f -print",  # the owner execute bit is no longer required
    },
    {
        "criteria": "18.6",
        "tests": ["test_tarball_without_regular_pnpm_is_refused"],
        "file": "image/fetch-pnpm.sh",
        "old": 'if [ -z "$exe" ]; then',
        "new": "if false; then",  # a tarball without a regular pnpm file is accepted
    },
]


def _test_method_names():
    names = set()
    for obj in globals().values():
        if isinstance(obj, type) and issubclass(obj, unittest.TestCase):
            names.update(n for n in dir(obj) if n.startswith("test_"))
    return names


class SecurityRuleRegisterTests(unittest.TestCase):
    def test_register_entries_are_well_formed_and_still_apply(self):
        text = read_bytes(SCRIPT).decode("utf-8")
        names = _test_method_names()
        for rule in SECURITY_RULES:
            with self.subTest("%s: %s" % (rule["criteria"], rule["old"][:40])):
                self.assertEqual(set(rule), {"criteria", "tests", "file", "old", "new"})
                self.assertEqual(rule["file"], "image/" + PROG)
                self.assertEqual(text.count(rule["old"]), 1, "old text must occur exactly once")
                self.assertNotEqual(rule["old"], rule["new"])
                self.assertTrue(rule["tests"])
                for name in rule["tests"]:
                    self.assertIn(name, names)
                # The mutated script must still parse, so a catch is not just a syntax error.
                scratch = tempfile.mkdtemp(prefix="fetch-pnpm-mutant-")
                self.addCleanup(force_rmtree, scratch)
                mutant = os.path.join(scratch, PROG)
                write_bytes(mutant, text.replace(rule["old"], rule["new"]).encode("utf-8"))
                check = subprocess.run([SH, "-n", mutant], capture_output=True, text=True)
                self.assertEqual(check.returncode, 0, check.stderr)

    def test_register_covers_criteria_18_3_18_4_and_18_6(self):
        covered = {rule["criteria"] for rule in SECURITY_RULES}
        self.assertLessEqual({"18.3", "18.4", "18.6"}, covered)


if __name__ == "__main__":
    unittest.main()
