"""Trust gate and shared helpers of the airlock guest image pipeline.

Everything that comes from an Alpine mirror passes through this module: it
downloads with /usr/bin/curl, verifies signatures and hashes from bytes already
in memory, and extracts archive members through one hardened function.

Only the standard library is used. Importing this module starts no process,
opens no network connection and writes no file (the interpreter's own bytecode
cache aside).

Layout: constants, exceptions, validators, PINS, then the cache and filesystem
helpers. Later sections (download, index, apk, member extraction) are appended
below, each under its own banner.
"""

from __future__ import annotations

import base64
import errno
import functools
import hashlib
import io
import os
import re
import stat
import subprocess
import tarfile
import tempfile
import unicodedata
import zlib
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from typing import Any, NamedTuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CURL = "/usr/bin/curl"
OPENSSL = "/usr/bin/openssl"
MIRROR_BASE = "https://dl-cdn.alpinelinux.org/alpine"
DOWNLOAD_CAP = 536_870_912  # largest file accepted from a download (512 MiB)
DECOMPRESS_CAP = 536_870_912  # largest output of one gzip stream (512 MiB)
CONNECT_TIMEOUT = 30  # curl --connect-timeout, seconds
MAX_TIME = 900  # curl --max-time, seconds
NAME_MAX_BYTES = 255  # longest accepted file name or key name

PINS_MAX_BYTES = 4096
PIN_KEYS = (
    "ALPINE_BRANCH",
    "MINIROOTFS",
    "MINIROOTFS_SHA256",
    "PNPM_VERSION",
    "PNPM_SHA256",
)

GO_MOD_TEXT = "module cache\n"  # Cache_Dir/go.mod: keeps `go ./...` out of cache trees

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class PinsError(Exception):
    """The PINS file breaks the grammar of requirement 3.

    `line` is the 1-based line number the error is about and `key` the Pin_Key,
    when there is one. Both also appear in the message.
    """

    def __init__(self, message: str, line: int | None = None, key: str | None = None):
        super().__init__(message)
        self.line = line
        self.key = key


class VerificationError(Exception):
    """A signature, hash or archive-structure check failed."""


class ExtractionError(Exception):
    """An archive member was refused by the member extractor."""


# ---------------------------------------------------------------------------
# Validators shared by the URL builder and the index parser (6.3, 8.4)
# ---------------------------------------------------------------------------

# Always use fullmatch: `$` and match() would let a trailing newline through.
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
KEY_NAME_RE = re.compile(r"[A-Za-z0-9@_+-][A-Za-z0-9@._+-]*[.]pub")


def is_valid_name(text: object) -> bool:
    """True if `text` is a file, package or version name that NAME_RE accepts.

    The pattern is ASCII only, so the character count tested here equals the
    byte count.
    """
    return (
        isinstance(text, str)
        and len(text) <= NAME_MAX_BYTES
        and NAME_RE.fullmatch(text) is not None
    )


def is_valid_key_name(text: object) -> bool:
    """True if `text` is a Key_Name that KEY_NAME_RE accepts (at most 255 bytes)."""
    return (
        isinstance(text, str)
        and len(text) <= NAME_MAX_BYTES
        and KEY_NAME_RE.fullmatch(text) is not None
    )


# ---------------------------------------------------------------------------
# PINS (requirement 3)
# ---------------------------------------------------------------------------

_PIN_VALUE_RE = re.compile(r"[A-Za-z0-9._-]+")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_BRANCH_RE = re.compile(r"v([0-9]+)\.([0-9]+)")
_MINIROOTFS_RE = re.compile(
    r"alpine-minirootfs-([0-9]+)\.([0-9]+)\.([0-9]+)-aarch64\.tar\.gz"
)
_PNPM_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


def _pins_error(source: str, line: int, key: str | None, message: str) -> PinsError:
    where = f"{source}: line {line}"
    if key is not None:
        where += f": {key}"
    return PinsError(f"{where}: {message}", line=line, key=key)


def parse_pins(data: bytes, source: str = "PINS") -> dict[str, str]:
    """Parse the bytes of a PINS file and return the five values.

    Grammar (requirement 3, criteria 1 to 3, 5 and 6): at most 4,096 bytes of
    UTF-8 with `\\n` line ends; every line is empty, a `#` comment, or
    KEY=VALUE; each of the five Pin_Keys appears exactly once and no other key
    appears; values match [A-Za-z0-9._-]+ and the per-key patterns.

    Raises PinsError naming the line number and, where there is one, the key.
    """
    if len(data) > PINS_MAX_BYTES:
        line = data[:PINS_MAX_BYTES].count(b"\n") + 1
        raise _pins_error(
            source, line, None, f"file is larger than {PINS_MAX_BYTES} bytes"
        )

    cr = data.find(b"\r")
    if cr != -1:
        raise _pins_error(
            source,
            data.count(b"\n", 0, cr) + 1,
            None,
            "carriage return; lines must end in \\n",
        )

    if data and not data.endswith(b"\n"):
        raise _pins_error(
            source, data.count(b"\n") + 1, None, "last line is not terminated by \\n"
        )

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _pins_error(
            source,
            data.count(b"\n", 0, exc.start) + 1,
            None,
            "file is not valid UTF-8",
        ) from None

    # split("\n") only: str.splitlines() would also split on \x0b, \x0c, U+2028...
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()

    values: dict[str, str] = {}
    key_line: dict[str, int] = {}
    for number, line in enumerate(lines, start=1):
        if line == "" or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise _pins_error(
                source, number, None, "expected an empty line, a # comment or KEY=VALUE"
            )
        if key not in PIN_KEYS:
            raise _pins_error(source, number, ascii(key), "unknown key")
        if key in values:
            raise _pins_error(
                source, number, key, f"key is already defined on line {key_line[key]}"
            )
        if _PIN_VALUE_RE.fullmatch(value) is None:
            raise _pins_error(
                source,
                number,
                key,
                f"value {ascii(value)} is empty or has characters outside [A-Za-z0-9._-]",
            )
        values[key] = value
        key_line[key] = number

    for key in PIN_KEYS:
        if key not in values:
            raise _pins_error(source, len(lines) + 1, key, "key is not defined")

    branch = values["ALPINE_BRANCH"]
    branch_match = _BRANCH_RE.fullmatch(branch)
    if branch_match is None:
        raise _pins_error(
            source,
            key_line["ALPINE_BRANCH"],
            "ALPINE_BRANCH",
            f"value {branch!r} does not match v<major>.<minor>",
        )

    minirootfs = values["MINIROOTFS"]
    rootfs_match = _MINIROOTFS_RE.fullmatch(minirootfs)
    if rootfs_match is None:
        raise _pins_error(
            source,
            key_line["MINIROOTFS"],
            "MINIROOTFS",
            f"value {minirootfs!r} does not match "
            "alpine-minirootfs-<major>.<minor>.<patch>-aarch64.tar.gz",
        )
    if rootfs_match.group(1, 2) != branch_match.group(1, 2):
        raise _pins_error(
            source,
            key_line["MINIROOTFS"],
            "MINIROOTFS",
            f"release {rootfs_match.group(1)}.{rootfs_match.group(2)} does not match "
            f"ALPINE_BRANCH {branch}",
        )

    if _PNPM_VERSION_RE.fullmatch(values["PNPM_VERSION"]) is None:
        raise _pins_error(
            source,
            key_line["PNPM_VERSION"],
            "PNPM_VERSION",
            f"value {values['PNPM_VERSION']!r} does not match <major>.<minor>.<patch>",
        )

    for key in ("MINIROOTFS_SHA256", "PNPM_SHA256"):
        if _SHA256_RE.fullmatch(values[key]) is None:
            raise _pins_error(
                source,
                key_line[key],
                key,
                "value is not 64 lowercase hexadecimal digits",
            )

    return {key: values[key] for key in PIN_KEYS}


def read_pins(pins_path: str) -> dict[str, str]:
    """Read and parse a PINS file; return {Pin_Key: value} for the five keys.

    The file must be a regular file of at most 4,096 bytes. Raises PinsError
    for a grammar break (naming line and key) and OSError if it cannot be read.
    """
    path = os.fspath(pins_path)
    # O_NONBLOCK keeps open() from hanging if the path is a FIFO; it has no
    # effect on a regular file.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        # Check the type on the raw fd: os.fdopen() itself raises on a directory.
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PinsError(f"{path}: not a regular file")
        handle = os.fdopen(fd, "rb")  # takes ownership of fd
    except BaseException:
        os.close(fd)
        raise
    with handle:
        data = handle.read(PINS_MAX_BYTES + 1)
    return parse_pins(data, source=path)


# ---------------------------------------------------------------------------
# Cache and filesystem helpers (requirements 1.6 to 1.8, 1.13, 14.7)
# ---------------------------------------------------------------------------

_STALE_SUFFIXES = (".new", ".old", ".part")
_STAGE_SUFFIXES = (".new", ".part")


def default_cache_dir(script_file: str) -> str:
    """Return the default Cache_Dir: `cache` next to the given script.

    Pass the script's own `__file__`. The result comes from that file's real
    path, never from the current directory or from PATH, so for
    `image/fetch-kernel.py` it is `image/cache`.
    """
    return os.path.join(os.path.dirname(os.path.realpath(script_file)), "cache")


def ensure_cache(cache_dir: str) -> None:
    """Create Cache_Dir and Cache_Dir/dl if absent, and make go.mod exact.

    `Cache_Dir/go.mod` ends up holding exactly `module cache` and one newline,
    so that `go ./...` skips the extracted trees. A wrong or symlinked go.mod
    is replaced by a fresh file; the write never goes through a symlink.
    """
    os.makedirs(cache_dir, exist_ok=True)
    os.makedirs(os.path.join(cache_dir, "dl"), exist_ok=True)
    _ensure_go_mod(os.path.join(cache_dir, "go.mod"))


def _ensure_go_mod(path: str) -> None:
    wanted = GO_MOD_TEXT.encode("ascii")
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISREG(info.st_mode) and info.st_size == len(wanted):
            with open(path, "rb") as handle:
                if handle.read() == wanted:
                    return  # already exact; leave it alone

    fd, tmp = tempfile.mkstemp(
        prefix="go.mod.", suffix=".tmp", dir=os.path.dirname(path)
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(wanted)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)  # replaces a symlink at `path`, never writes through it
    except BaseException:
        with suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def _clean_path(path: str) -> str:
    """Strip trailing slashes and refuse a path with no real final component."""
    stripped = os.fspath(path).rstrip("/")
    if os.path.basename(stripped) in ("", ".", ".."):
        raise ValueError(f"refusing path without a final name component: {path!r}")
    return stripped


def _make_searchable(dir_fd: int, name: str) -> None:
    """Give a real directory owner rwx so its contents can be listed and removed."""
    try:
        os.chmod(name, 0o700, dir_fd=dir_fd, follow_symlinks=False)
    except NotImplementedError:  # platform without lchmod semantics
        os.chmod(name, 0o700, dir_fd=dir_fd)


def _remove_at(dir_fd: int, name: str) -> bool:
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode):
        os.unlink(name, dir_fd=dir_fd)  # a symlink is unlinked, never followed
        return True

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except PermissionError:
        _make_searchable(dir_fd, name)
        fd = os.open(name, flags, dir_fd=dir_fd)
    try:
        mode = os.fstat(fd).st_mode
        if mode & 0o700 != 0o700:  # e.g. var/empty with mode 0555
            os.fchmod(fd, stat.S_IMODE(mode) | 0o700)
        for child in os.listdir(fd):
            _remove_at(fd, child)
    finally:
        os.close(fd)
    os.rmdir(name, dir_fd=dir_fd)
    return True


def remove_tree(path: str) -> bool:
    """Remove a file, symlink or directory tree without following any symlink.

    A symlink at `path`, or inside the tree, is unlinked itself and its target
    is left alone. Directories that lack owner write permission (mode 0555 and
    the like) are made removable first. Returns False if `path` is absent.
    Raises ValueError for an empty path, `.`, `..` or `/`.
    """
    stripped = _clean_path(path)
    parent, name = os.path.split(stripped)
    try:
        parent_fd = os.open(parent or ".", os.O_RDONLY | os.O_DIRECTORY)
    except (FileNotFoundError, NotADirectoryError):
        return False
    try:
        return _remove_at(parent_fd, name)
    finally:
        os.close(parent_fd)


def remove_stale(path: str) -> bool:
    """Remove a leftover `.new`, `.old` or `.part` path from an earlier run.

    Same as remove_tree, but refuses (ValueError) any path whose name does not
    end in one of those three suffixes, so a caller cannot delete a live
    artifact by mistake. Returns False if the path is absent.
    """
    if not _clean_path(path).endswith(_STALE_SUFFIXES):
        raise ValueError(f"not a .new, .old or .part path: {path!r}")
    return remove_tree(path)


def _swap_into_place(final: str, stage: str, old: str) -> None:
    try:
        info = os.lstat(stage)
    except FileNotFoundError:
        raise FileNotFoundError(
            errno.ENOENT, "staging path was never created", stage
        ) from None

    if not stat.S_ISDIR(info.st_mode):
        # One atomic rename. Replaces a file or symlink at `final`; fails with
        # IsADirectoryError if `final` is a directory.
        os.replace(stage, final)
        return

    # A directory cannot be renamed over a non-empty one: park the current
    # `final` as `.old`, rename the new tree in, then drop `.old`.
    displaced = False
    try:
        os.lstat(final)
    except FileNotFoundError:
        pass
    else:
        os.rename(final, old)
        displaced = True
    try:
        os.rename(stage, final)
    except BaseException:
        if displaced:
            with suppress(OSError):
                os.rename(old, final)
        raise
    if displaced:
        remove_tree(old)


@contextmanager
def atomic_replace(final_path: str, suffix: str = ".new") -> Iterator[str]:
    """Stage an artifact beside `final_path` and swap it in on clean exit.

    Yields the staging path `final_path + suffix` (`.new` or `.part`). The
    caller creates a file or a directory there. Stale `<final>.new`,
    `<final>.part` and `<final>.old` paths from an earlier run are removed
    first, without following symlinks.

    On a clean exit the staging path replaces `final_path`: one atomic rename
    for a file, and for a directory the sequence final -> `.old`, stage ->
    final, remove `.old`. On any exception the staging path is removed and the
    previous `final_path` is left untouched; the exception propagates.
    """
    if suffix not in _STAGE_SUFFIXES:
        raise ValueError(f"suffix must be one of {_STAGE_SUFFIXES}, got {suffix!r}")
    final = _clean_path(final_path)
    stage = final + suffix
    old = final + ".old"
    for leftover in _STALE_SUFFIXES:
        remove_stale(final + leftover)
    try:
        yield stage
        _swap_into_place(final, stage, old)
    except BaseException:
        with suppress(OSError):
            remove_tree(stage)
        raise


# ---------------------------------------------------------------------------
# Download and download cache (requirement 6; requirement 14.8 for the minirootfs)
# ---------------------------------------------------------------------------
#
# Two functions share the work:
#
#   download()        Runs /usr/bin/curl (the only code in the pipeline that
#                     does) into Cache_Dir/dl/<name>.part, reads that file back
#                     once and returns the bytes. The .part stays, so that the
#                     caller can give it its final name after verification or
#                     discard it.
#   fetch_verified()  The entry point the scripts use. It takes a verify
#                     function, reuses a file that is already in dl/ or calls
#                     download(), and gives a file its final name in dl/ only
#                     after verify accepted its bytes. A file at a final name
#                     in dl/ has therefore passed verification once, and it is
#                     verified again every time it is used.
#
# Verification does not live here. A verify function takes bytes and raises
# VerificationError (requirement 6.10), so tests call it with no network and no
# process.

ARCH = "aarch64"
REPOSITORIES = ("main", "community")
_CURL_EXIT_MAXSIZE = 63  # curl's status when --max-filesize is exceeded


def _check_file_name(name: str) -> None:
    """Raise VerificationError unless `name` is an acceptable file name (6.3)."""
    if not is_valid_name(name):
        raise VerificationError(
            f"refusing file name {ascii(name)[:100]}: "
            f"it must match {NAME_RE.pattern} and be at most {NAME_MAX_BYTES} bytes"
        )


def download_url(branch: str, repository: str | None, file_name: str) -> str:
    """Return the one URL that `file_name` may be downloaded from (6.2).

    The URL is `<MIRROR_BASE>/<branch>/<section>/aarch64/<file_name>`, where
    `section` is the Repository (`main` or `community`) or, for `repository`
    None, the `releases` directory that holds the minirootfs. Raises
    VerificationError for a branch that is not `v<major>.<minor>`, any other
    repository, or a file name that breaks requirement 6 criterion 3.
    """
    if not isinstance(branch, str) or _BRANCH_RE.fullmatch(branch) is None:
        raise VerificationError(f"refusing Alpine branch {ascii(branch)[:100]}")
    if repository is None:
        section = "releases"
    elif repository in REPOSITORIES:
        section = repository
    else:
        raise VerificationError(f"refusing repository {ascii(repository)[:100]}")
    _check_file_name(file_name)
    return f"{MIRROR_BASE}/{branch}/{section}/{ARCH}/{file_name}"


def _curl_argv(url: str, output: str) -> list[str]:
    """The curl command line of requirement 6.1: an argument list, never a string."""
    return [
        CURL,
        "--fail",
        "--silent",
        "--show-error",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        str(CONNECT_TIMEOUT),
        "--max-time",
        str(MAX_TIME),
        "--max-filesize",
        str(DOWNLOAD_CAP),
        "--output",
        output,
        url,
    ]


def _curl_failure(file_name: str, completed: subprocess.CompletedProcess) -> str:
    status = completed.returncode
    note = ""
    if status == _CURL_EXIT_MAXSIZE:
        note = " (file larger than the download cap)"
    said = (completed.stderr or b"").decode("utf-8", "replace").strip()
    detail = f": {ascii(said[:200])}" if said else ""
    return f"download of {file_name} failed: curl exit status {status}{note}{detail}"


def _read_capped(path: str, name: str) -> bytes:
    """Read a whole regular file, never more than DOWNLOAD_CAP + 1 bytes.

    A symlink or a file that is not a regular file is refused (OSError). A file
    larger than DOWNLOAD_CAP is refused (VerificationError) before any of it is
    read. The read asks for the file size plus one byte, so a file that changes
    while it is read is noticed (OSError) and the request never exceeds the cap
    plus one byte.
    """
    # O_NOFOLLOW refuses a symlink; O_NONBLOCK keeps open() from hanging on a FIFO.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"{name}: not a regular file")
        if info.st_size > DOWNLOAD_CAP:
            raise VerificationError(
                f"{name}: file is larger than the download cap of {DOWNLOAD_CAP} bytes"
            )
        handle = os.fdopen(fd, "rb")  # takes ownership of fd
    except BaseException:
        os.close(fd)
        raise
    with handle:
        data = handle.read(info.st_size + 1)
    if len(data) != info.st_size:
        raise OSError(f"{name}: file changed while it was read")
    return data


def _discard(path: str) -> None:
    """Remove a path that must not stay in dl/, without following a symlink."""
    with suppress(OSError):
        remove_tree(path)


def download(
    cache_dir: str,
    branch: str,
    repository: str | None,
    file_name: str,
    *,
    cache_name: str | None = None,
) -> bytes:
    """Download one file with curl and return its bytes. The bytes are NOT verified.

    `repository` is `main`, `community`, or None for the `releases` directory
    (see download_url). curl writes `Cache_Dir/dl/<file_name>.part` (option
    `--output`, mirror URL only, https only, the timeouts and size limit of
    requirement 6.1). The file is then read once, with at most DOWNLOAD_CAP + 1
    bytes in memory, and its bytes are returned.

    `cache_name` is the name used below `dl/` when it must differ from the
    name in the URL. The two index archives are both called `APKINDEX.tar.gz`
    on the mirror, so they need distinct names in `dl/`. It follows the same
    file-name rule as `file_name`. The default is `file_name`.

    On success the `.part` file is left in place for fetch_verified(), which
    renames it after verification. On any failure the `.part` file is removed
    and nothing is returned: a non-zero curl status raises OSError that states
    the status and the file name, and a file larger than DOWNLOAD_CAP raises
    VerificationError. A stale `.part` from an earlier run is removed first,
    without following a symlink.

    Call fetch_verified() instead of this function unless you hold the verify
    step yourself: nothing here makes the bytes trustworthy.
    """
    url = download_url(branch, repository, file_name)
    if cache_name is None:
        cache_name = file_name
    else:
        _check_file_name(cache_name)
    dl_dir = os.path.join(cache_dir, "dl")
    part = os.path.join(dl_dir, cache_name + ".part")
    os.makedirs(dl_dir, exist_ok=True)
    remove_stale(part)
    try:
        completed = subprocess.run(
            _curl_argv(url, part),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
        if completed.returncode != 0:
            raise OSError(_curl_failure(file_name, completed))
        return _read_capped(part, file_name)
    except BaseException:
        _discard(part)
        raise


def _is_cache_hit(final: str) -> bool:
    """True if `final` is a regular file. Anything else at that name is removed."""
    try:
        info = os.lstat(final)
    except FileNotFoundError:
        return False
    if stat.S_ISREG(info.st_mode):
        return True
    remove_tree(final)  # a symlink, directory or special file is never a cache hit
    return False


def fetch_verified(
    cache_dir: str,
    branch: str,
    repository: str | None,
    file_name: str,
    verify: Callable[[bytes], Any],
    *,
    cache_name: str | None = None,
) -> Any:
    """Return `verify(data)` for `Cache_Dir/dl/<file_name>`, downloading only if absent.

    `verify` takes the bytes of the file and returns whatever the caller wants
    to keep (the records of an index, a Verified_Apk, the bytes themselves). It
    raises VerificationError to refuse the bytes.

    `cache_name` replaces `file_name` as the name below `dl/` (and in error
    messages) when the mirror's file name is not unique per download; see
    download(). Everything said below about `dl/<file_name>` then holds for
    `dl/<cache_name>`.

    * A regular file already at `dl/<file_name>` is read once (6.7) and goes
      through the same `verify` as a fresh download. No download happens.
    * Otherwise download() fetches `dl/<file_name>.part`. After `verify`
      accepts its bytes, the `.part` file is renamed to `dl/<file_name>` (6.4).
      Until then the final name does not exist.
    * If `verify` raises VerificationError, the file (cached or `.part`) is
      removed from dl/ and a VerificationError that names the file and carries
      the check's message is raised (6.8). There is no second download attempt.
    * If anything else goes wrong while a fresh file is pending, the `.part`
      file is removed. A cached file is left alone for any error that is not a
      verification failure.
    """
    _check_file_name(file_name)
    if cache_name is None:
        cache_name = file_name
        extra: dict[str, str] = {}
    else:
        _check_file_name(cache_name)
        extra = {"cache_name": cache_name}
    final = os.path.join(cache_dir, "dl", cache_name)
    part = final + ".part"
    cached = _is_cache_hit(final)
    if cached:
        try:
            data = _read_capped(final, cache_name)  # the only read of this file
        except VerificationError:  # over the cap: it cannot be a verified file
            _discard(final)
            raise
    else:
        # `extra` is empty unless cache_name was given, so a stand-in for
        # download() with the four-argument signature keeps working.
        data = download(cache_dir, branch, repository, file_name, **extra)  # leaves `part`
    try:
        result = verify(data)
        if not cached:
            os.replace(part, final)  # the final name appears only after verify
    except VerificationError as exc:
        _discard(final if cached else part)
        raise VerificationError(f"{cache_name}: {exc}") from exc
    except BaseException:
        if not cached:
            _discard(part)
        raise
    return result


# ---------------------------------------------------------------------------
# Gzip streams and tar members (shared by index and apk verification)
# ---------------------------------------------------------------------------
#
# Every archive from a mirror is a run of complete gzip streams that each hold
# a tar. These helpers split and read them from bytes already in memory. They
# raise VerificationError (never a zlib or tarfile error), and no message holds
# any byte of the data.
#
# _inflate_gzip_stream() inflates ONE stream at an offset and says where it
# ended. A caller that must hash the compressed bytes of a later stream before
# it inflates it (the apk's Data_Stream, requirement 9.6) uses it on its own.
# _split_gzip_streams() is the strict "exactly N streams and nothing after"
# splitter built on top of it.


class _GzipStream(NamedTuple):
    compressed: bytes  # the stream as it sits in the file, header to trailer
    content: bytes  # what it inflates to


def _shown(value: object, limit: int = 60) -> str:
    """`value` as ascii text cut to `limit` characters, for an error message."""
    text = ascii(value)
    return text if len(text) <= limit else text[:limit] + "..."


def _inflate_gzip_stream(data: bytes, start: int = 0) -> tuple[bytes, int]:
    """Inflate the one complete gzip stream that begins at data[start].

    Returns (content, end): the inflated bytes and the offset just after the
    stream's trailer. Raises VerificationError if the stream is damaged or
    incomplete (this includes `start` at the end of `data`) or inflates to more
    than DECOMPRESS_CAP bytes. At most DECOMPRESS_CAP + 1 bytes are produced.
    """
    inflater = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16)  # gzip framing only
    try:
        content = inflater.decompress(memoryview(data)[start:], DECOMPRESS_CAP + 1)
    except zlib.error as exc:
        raise VerificationError(f"not a valid gzip stream ({exc})") from None
    if len(content) > DECOMPRESS_CAP:
        raise VerificationError(
            f"gzip stream inflates to more than {DECOMPRESS_CAP} bytes"
        )
    if not inflater.eof:
        raise VerificationError("gzip stream is incomplete")
    return content, len(data) - len(inflater.unused_data)


def _split_gzip_streams(data: bytes, count: int) -> list[_GzipStream]:
    """Split `data` into exactly `count` complete gzip streams, nothing after.

    Raises VerificationError for fewer or more streams, a byte after the last
    stream, a stream that does not inflate, is cut short or is over the cap.
    """
    streams: list[_GzipStream] = []
    pos = 0
    while len(streams) < count and pos < len(data):
        try:
            content, end = _inflate_gzip_stream(data, pos)
        except VerificationError as exc:
            raise VerificationError(f"gzip stream {len(streams) + 1}: {exc}") from None
        streams.append(_GzipStream(bytes(data[pos:end]), content))
        pos = end
    if len(streams) < count:
        raise VerificationError(
            f"holds {len(streams)} gzip stream(s), expected exactly {count}"
        )
    if pos != len(data):
        raise VerificationError(f"has bytes after gzip stream {count}")
    return streams


class _TarEntry(NamedTuple):
    name: str
    regular: bool  # a plain regular file; a link, directory, device, sparse file... is not
    data: bytes | None  # the content, only for a regular entry that `want` selected


def _read_tar_entries(
    tar_bytes: bytes,
    want: Callable[[str], bool],
    max_entries: int | None = None,
) -> list[_TarEntry]:
    """List the members of an in-memory tar, reading the data of selected ones.

    `want(name)` picks the regular members whose content is read. Nothing is
    extracted or written. A tar without end-of-archive blocks (apk streams are
    cut that way) is fine. Raises VerificationError for a tar that cannot be
    read, for a member whose data is cut short, and for more than `max_entries`
    members when a limit is given.
    """
    entries: list[_TarEntry] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as archive:
            for info in archive:
                if max_entries is not None and len(entries) >= max_entries:
                    raise VerificationError(
                        f"tar holds more than {max_entries} member(s)"
                    )
                regular = info.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                data = None
                if regular and want(info.name):
                    handle = archive.extractfile(info)
                    data = b"" if handle is None else handle.read()
                    if len(data) != info.size:
                        raise VerificationError("tar member data is cut short")
                entries.append(_TarEntry(info.name, regular, data))
    except (tarfile.TarError, EOFError, ValueError) as exc:
        raise VerificationError(
            f"not a readable tar archive ({type(exc).__name__})"
        ) from None
    return entries


# ---------------------------------------------------------------------------
# Index parsing (requirement 8)
# ---------------------------------------------------------------------------
#
# The Index_Text is a run of records. A record is a block of `X:value` lines,
# X one ASCII letter, and an empty line ends a block. Only the fields the
# pipeline uses are kept: P, V, A, C, D, p, k and S. Every other field letter
# (T, U, L, o, m, t, c, I, i, ...) is checked for the `X:` shape and the
# one-per-record rule and then dropped.
#
# The parser is strict and runs only on text whose signature was verified, but
# it does not rely on that: it never lets a malformed record through.

_FIELD_START_RE = re.compile(r"[A-Za-z]:")  # used with match(): the line's first two chars
_CHECKSUM_RE = re.compile(r"Q1[A-Za-z0-9+/]{27}=")
_DECIMAL_RE = re.compile(r"[0-9]+")  # ASCII digits only, unlike \d
_INDEX_ARCHITECTURES = ("aarch64", "noarch")
_INDEX_REQUIRED_FIELDS = ("P", "V", "A", "C")
_PRIORITY_MAX = 65_535  # largest k:
_SIZE_MAX_DIGITS = 18  # S: is "a decimal integer"; this keeps int() well inside range


@dataclass(frozen=True)
class IndexRecord:
    """One package of an apk index, with the fields the pipeline uses.

    P name, V version, A architecture, C control checksum (`Q1` + base64 of a
    SHA-1), D dependency tokens, p provided tokens, k provider priority (0 when
    the record has no `k:`), S package size (None when the record has no `S:`).
    D and p hold the space-separated tokens of the line, unchanged: version
    operators, `!` and the like are the resolver's business.
    """

    P: str
    V: str
    A: str
    C: str
    D: tuple[str, ...] = ()
    p: tuple[str, ...] = ()
    k: int = 0
    S: int | None = None


def _index_error(number: int, message: str) -> VerificationError:
    return VerificationError(f"index record {number}: {message}")


def _index_decimal(number: int, letter: str, value: str, maximum: int | None) -> int:
    if _DECIMAL_RE.fullmatch(value) is None:
        raise _index_error(
            number, f"field {letter} is not a decimal integer: {_shown(value)}"
        )
    digits = value.lstrip("0")
    if len(digits) > _SIZE_MAX_DIGITS:
        raise _index_error(number, f"field {letter} is too large: {_shown(value)}")
    result = int(digits) if digits else 0
    if maximum is not None and result > maximum:
        raise _index_error(
            number, f"field {letter} is above {maximum}: {_shown(value)}"
        )
    return result


def _index_record(number: int, fields: dict[str, str]) -> IndexRecord:
    """Check the fields of record `number` (1-based) and build the record."""
    for letter in _INDEX_REQUIRED_FIELDS:
        if letter not in fields:
            raise _index_error(number, f"field {letter} is missing")
    for letter in ("P", "V"):
        if not is_valid_name(fields[letter]):
            raise _index_error(
                number,
                f"field {letter} does not match {NAME_RE.pattern} "
                f"(at most {NAME_MAX_BYTES} bytes): {_shown(fields[letter])}",
            )
    if fields["A"] not in _INDEX_ARCHITECTURES:
        raise _index_error(
            number,
            f"field A must be one of {', '.join(_INDEX_ARCHITECTURES)}: "
            f"{_shown(fields['A'])}",
        )
    if _CHECKSUM_RE.fullmatch(fields["C"]) is None:
        raise _index_error(
            number,
            f"field C does not match {_CHECKSUM_RE.pattern}: {_shown(fields['C'])}",
        )
    priority = 0
    if "k" in fields:
        priority = _index_decimal(number, "k", fields["k"], _PRIORITY_MAX)
    size = None
    if "S" in fields:
        size = _index_decimal(number, "S", fields["S"], None)
    return IndexRecord(
        P=fields["P"],
        V=fields["V"],
        A=fields["A"],
        C=fields["C"],
        D=tuple(token for token in fields.get("D", "").split(" ") if token),
        p=tuple(token for token in fields.get("p", "").split(" ") if token),
        k=priority,
        S=size,
    )


def parse_index_text(text: str | bytes) -> list[IndexRecord]:
    """Parse Index_Text into its records, in file order (requirement 8.1 to 8.5).

    `text` is a str, or bytes that must be valid UTF-8. Records are blocks of
    lines separated by one or more empty lines; empty lines at either end are
    ignored. Lines are split on `\\n` only. Every line of a block must be
    `X:value` with X one ASCII letter, and a letter may appear once per record.
    Raises VerificationError (and returns no records) for invalid UTF-8, a line
    that is not `X:value`, a repeated letter, a missing P, V, A or C (the message
    names the 1-based record number), or a value that breaks its pattern:
    P and V `[A-Za-z0-9][A-Za-z0-9._+-]*` up to 255 bytes, A `aarch64` or
    `noarch`, C `Q1` plus 27 base64 characters and `=`, k a decimal integer from
    0 to 65,535, S a decimal integer of at most 18 digits after leading zeros.
    """
    if not isinstance(text, str):
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError:
            raise VerificationError("index text is not valid UTF-8") from None

    records: list[IndexRecord] = []
    fields: dict[str, str] = {}
    # split("\n") only: str.splitlines() would also split on \x0b, \x0c, U+2028...
    for line_number, line in enumerate(text.split("\n"), start=1):
        if line == "":
            if fields:
                records.append(_index_record(len(records) + 1, fields))
                fields = {}
            continue
        number = len(records) + 1
        if _FIELD_START_RE.match(line) is None:
            raise _index_error(
                number, f"line {line_number} is not of the form X:value"
            )
        letter = line[0]
        if letter in fields:
            raise _index_error(number, f"field {letter} appears twice")
        fields[letter] = line[2:]
    if fields:
        records.append(_index_record(len(records) + 1, fields))
    return records


# ---------------------------------------------------------------------------
# Index signature verification and loading (requirements 7 and 8.6)
# ---------------------------------------------------------------------------
#
# An Index_Archive is two gzip streams. The first holds one tar member, the
# signature, named `.SIGN.RSA.<key>` (RSA over SHA-1) or `.SIGN.RSA256.<key>`
# (RSA over SHA-256). The second holds the index (`DESCRIPTION` and
# `APKINDEX`). The signature covers the exact compressed bytes of the second
# stream. Trust comes from one place: a key file in the checked-in Key_Dir.
#
# Order of work in verify_index(): split the two streams, read the signature
# member, accept its digest prefix and Key_Name, locate the key in Key_Dir,
# check the signature with openssl, and only then read and parse the
# Index_Text. Nothing outside Key_Dir is opened for the key lookup, and the
# signature check starts only from a Key_Name that passed the validators.

INDEX_FILE_NAME = "APKINDEX.tar.gz"  # the mirror's name, the same in every Repository
INDEX_MEMBER_NAME = "APKINDEX"
SIGNATURE_MAX_BYTES = 16_384  # an RSA signature is at most a few hundred bytes
_SIGNATURE_PREFIXES = ((".SIGN.RSA256.", "sha256"), (".SIGN.RSA.", "sha1"))
_OPENSSL_VERIFIED = b"Verified OK\n"


def default_key_dir() -> str:
    """Return the checked-in Key_Dir, `image/pins/alpine-keys`.

    It is found from this module's own file path, never from the current
    directory or from PATH.
    """
    here = os.path.dirname(os.path.realpath(__file__))
    return os.path.join(here, "pins", "alpine-keys")


def _signature_kind(member_name: str) -> tuple[str, str]:
    """Return (digest, Key_Name) for a Signature_Member name, or raise.

    `.SIGN.RSA.` selects SHA-1 and `.SIGN.RSA256.` selects SHA-256; any other
    prefix (`.SIGN.DSA.`, `.SIGN.RSA512.`, ...) is refused. The Key_Name is
    untrusted: it is returned only if is_valid_key_name() accepts it, which
    rules out `/`, `\\`, NUL, a leading `.`, an absolute path and more than 255
    bytes. The message never repeats the name.
    """
    for prefix, digest in _SIGNATURE_PREFIXES:
        if member_name.startswith(prefix):
            key_name = member_name[len(prefix) :]
            break
    else:
        raise VerificationError(
            "signature member has an unsupported type "
            "(only .SIGN.RSA. and .SIGN.RSA256. are accepted)"
        )
    if not is_valid_key_name(key_name):
        raise VerificationError(
            f"signature key name does not match {KEY_NAME_RE.pattern} "
            f"or is longer than {NAME_MAX_BYTES} bytes"
        )
    return digest, key_name


def _locate_key(key_dir: str, key_name: str) -> str:
    """Return the path of the regular file `Key_Dir/<key_name>`.

    `key_name` must already have passed is_valid_key_name(), so it has no path
    separator and the path stays directly inside `key_dir`. A symlink is never
    followed. Raises VerificationError (naming the key) if the file is absent
    or is not a regular file.
    """
    path = os.path.join(os.fspath(key_dir), key_name)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except (FileNotFoundError, NotADirectoryError):
        raise VerificationError(
            f"unknown signing key {key_name}: there is no such file in the key directory"
        ) from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):  # O_NOFOLLOW met a symlink
            raise VerificationError(
                f"signing key {key_name} is a symlink, not a regular file"
            ) from None
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise VerificationError(f"signing key {key_name} is not a regular file")
    finally:
        os.close(fd)
    return path


def _openssl_accepts(
    digest: str, key_path: str, signature: bytes, signed_bytes: bytes
) -> bool:
    """Run `openssl dgst -<digest> -verify <key> -signature <file>` on `signed_bytes`.

    The signature goes into a file with mode 0600 inside a fresh directory with
    mode 0700. Both are removed before this returns, whatever happens. The
    signed bytes go to openssl on standard input. True only for exit status 0
    and standard output of exactly `Verified OK` and a newline.
    """
    scratch = tempfile.mkdtemp(prefix="airlock-sig.")  # created with mode 0700
    try:
        os.chmod(scratch, 0o700)
        signature_path = os.path.join(scratch, "signature")
        fd = os.open(
            signature_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        try:
            os.fchmod(fd, 0o600)  # exact, whatever the umask
            handle = os.fdopen(fd, "wb")  # takes ownership of fd
        except BaseException:
            os.close(fd)
            raise
        with handle:
            handle.write(signature)
        completed = subprocess.run(
            [
                OPENSSL,
                "dgst",
                f"-{digest}",
                "-verify",
                key_path,
                "-signature",
                signature_path,
            ],
            input=signed_bytes,
            capture_output=True,
            check=False,
        )
    finally:
        remove_tree(scratch)
    return completed.returncode == 0 and completed.stdout == _OPENSSL_VERIFIED


def _verify_index(archive_bytes: bytes, key_dir: str) -> list[IndexRecord]:
    """The work of verify_index(), without the repository name in its errors."""
    signature_stream, content_stream = _split_gzip_streams(archive_bytes, 2)

    # Stream 1: exactly one regular member, the signature.
    signature_entries = _read_tar_entries(
        signature_stream.content, want=lambda name: True, max_entries=1
    )
    if len(signature_entries) != 1:
        raise VerificationError("signature stream holds no member")
    signature_entry = signature_entries[0]
    if not signature_entry.regular or signature_entry.data is None:
        raise VerificationError("signature member is not a regular file")
    digest, key_name = _signature_kind(signature_entry.name)
    signature = signature_entry.data
    if not 0 < len(signature) <= SIGNATURE_MAX_BYTES:
        raise VerificationError(
            f"signature is empty or larger than {SIGNATURE_MAX_BYTES} bytes"
        )

    # The signature check. Signed_Bytes are the compressed bytes of stream 2.
    key_path = _locate_key(key_dir, key_name)
    if not _openssl_accepts(digest, key_path, signature, content_stream.compressed):
        raise VerificationError("signature check failed")

    # Only now is the index read and parsed.
    index_entries = [
        entry
        for entry in _read_tar_entries(
            content_stream.content, want=lambda name: name == INDEX_MEMBER_NAME
        )
        if entry.name == INDEX_MEMBER_NAME
    ]
    if len(index_entries) != 1:
        raise VerificationError(
            f"index stream holds {len(index_entries)} members named "
            f"{INDEX_MEMBER_NAME}, expected exactly 1"
        )
    if not index_entries[0].regular or index_entries[0].data is None:
        raise VerificationError(f"index member {INDEX_MEMBER_NAME} is not a regular file")
    return parse_index_text(index_entries[0].data)


def verify_index(
    archive_bytes: bytes, key_dir: str, repository: str
) -> list[IndexRecord]:
    """Verify an Index_Archive and return its records (requirements 7.1 to 7.10).

    `archive_bytes` is the whole `APKINDEX.tar.gz` of `repository`. `key_dir` is
    the Key_Dir, see default_key_dir(). The archive is accepted only if it
    holds exactly two complete gzip streams and nothing after them; the first
    holds one regular member named `.SIGN.RSA.<key>` (SHA-1) or
    `.SIGN.RSA256.<key>` (SHA-256); the Key_Name is acceptable and names a
    regular file directly inside `key_dir`; openssl verifies the signature over
    the compressed bytes of the second stream with that key; and the second
    stream holds one regular member `APKINDEX` that parse_index_text() accepts.
    The index is read and parsed only after the signature check succeeded.

    Raises VerificationError for any failure. Its message names `repository`
    and holds no byte of the archive, except the Key_Name of an unknown key
    (which already passed the key-name validator). No records are returned on a
    failure. OSError propagates if openssl cannot be run or the key cannot be
    read. Nothing outside `key_dir` is opened for the key.
    """
    try:
        return _verify_index(archive_bytes, os.fspath(key_dir))
    except VerificationError as exc:
        raise VerificationError(f"index of repository {repository}: {exc}") from None


def load_index(
    cache_dir: str,
    branch: str,
    repository: str,
    key_dir: str | None = None,
) -> list[IndexRecord]:
    """Download, verify and parse the index of one Repository (requirement 8.6).

    The file is `<MIRROR_BASE>/<branch>/<repository>/aarch64/APKINDEX.tar.gz`,
    where `repository` is `main` or `community`. It is kept in
    `Cache_Dir/dl/APKINDEX-<branch>-<repository>.tar.gz`, a name of its own
    because the mirror calls both files `APKINDEX.tar.gz`. fetch_verified() does
    the caching: a file already in `dl/` is verified again and not downloaded
    again, and a file that fails verification is removed.

    `key_dir` defaults to default_key_dir(). Raises VerificationError for a
    repository or branch the URL builder refuses and for any verification
    failure, and OSError for a failed download.
    """
    if repository not in REPOSITORIES:
        raise VerificationError(f"refusing repository {_shown(repository)}")
    download_url(branch, repository, INDEX_FILE_NAME)  # validates the branch
    keys = default_key_dir() if key_dir is None else key_dir
    return fetch_verified(
        cache_dir,
        branch,
        repository,
        INDEX_FILE_NAME,
        lambda data: verify_index(data, keys, repository),
        cache_name=f"APKINDEX-{branch}-{repository}.tar.gz",
    )


# ---------------------------------------------------------------------------
# Apk verification (requirement 9)
# ---------------------------------------------------------------------------
#
# An Apk_File is three gzip streams one after another: the signature, the
# control stream (a tar of `.PKGINFO` and the install scripts) and the data
# stream (a tar of the files the package installs). The only trust root is the
# verified index; each link of the chain is a hash over COMPRESSED bytes:
#
#     verified index --C:--> control stream --datahash--> data stream
#
# `C:` is `Q1` plus the base64 of the SHA-1 of the control stream. `.PKGINFO`
# in the control stream holds `datahash = <hex>`, the SHA-256 of the data
# stream. The signature stream is only skipped: its content is never used.
#
# Order of work in verify_apk():
#
#   1. Inflate stream 1 (signature) and stream 2 (control). A gzip stream has
#      no length field, so inflating is the only way to learn where one ends.
#      Both are bounded by DECOMPRESS_CAP. Neither is parsed yet.
#   2. Check `C:` against the SHA-1 of the compressed control stream (9.3).
#   3. Only now read the control tar: exactly one `.PKGINFO` with exactly one
#      `datahash` line of 64 lowercase hex digits (9.4).
#   4. Check the datahash against the SHA-256 of EVERYTHING after the control
#      stream (9.5). The data stream is still compressed here, so a
#      decompression bomb with a wrong hash dies on this check (9.6), and so
#      does a file with a fourth stream or bytes after the third.
#   5. Only after both hashes matched, inflate the remainder as exactly one
#      complete gzip stream with no byte after it (9.1), within the cap, and
#      return that tar.
#
# Every step works on one immutable `bytes` snapshot taken on entry, so the
# bytes that were hashed are the bytes that were inflated (9.9).
#
# This section holds verification only. Turning the returned tar into members
# and writing them is the member extractor's job and is appended after this
# section.

APK_STREAM_COUNT = 3  # signature, control, data
PKGINFO_MEMBER_NAME = ".PKGINFO"

# Bytes patterns: a Pkginfo may hold any byte in its free-text fields, and a
# decode error must not be a way to hide a line.
_DATAHASH_LINE_RE = re.compile(rb"datahash[ \t]*=")  # used with match(): any datahash line
_DATAHASH_VALUE_RE = re.compile(rb"datahash = ([0-9a-f]{64})")  # used with fullmatch()


@dataclass(frozen=True)
class VerifiedApk:
    """An Apk_File whose control and data hashes matched its index record.

    `data_stream_tar` is the inflated Data_Stream: the tar of the files the
    package installs. It was inflated from the very bytes whose SHA-256 matched
    the datahash, only after that match. The tar itself has not been parsed.
    """

    data_stream_tar: bytes


def _apk_inflate(data: bytes, start: int, number: int, label: str) -> tuple[bytes, int]:
    """Inflate apk stream `number` (1-based) that begins at data[start].

    Returns (content, end). Raises VerificationError if no stream starts there
    (the apk holds fewer than three) or the stream is damaged, incomplete or
    over the cap. The message names the stream and holds no byte of `data`.
    """
    if start >= len(data):
        raise VerificationError(
            f"holds {number - 1} gzip stream(s), expected exactly {APK_STREAM_COUNT}"
        )
    try:
        return _inflate_gzip_stream(data, start)
    except VerificationError as exc:
        raise VerificationError(f"gzip stream {number} ({label}): {exc}") from None


def _pkginfo_datahash(control_tar: bytes) -> str:
    """Return the Datahash (64 lowercase hex digits) from the control tar's Pkginfo.

    Requires exactly one member named `.PKGINFO`, a regular file, holding
    exactly one line that starts with `datahash` and `=`, and that line must be
    exactly `datahash = <64 lowercase hexadecimal digits>`. A comment line or a
    line for another key never counts. Raises VerificationError otherwise. No
    message repeats a byte of the Pkginfo.
    """
    try:
        entries = [
            entry
            for entry in _read_tar_entries(
                control_tar, want=lambda name: name == PKGINFO_MEMBER_NAME
            )
            if entry.name == PKGINFO_MEMBER_NAME
        ]
    except VerificationError as exc:
        raise VerificationError(f"control stream: {exc}") from None
    if not entries:
        raise VerificationError(f"control stream holds no {PKGINFO_MEMBER_NAME} member")
    if len(entries) > 1:
        raise VerificationError(
            f"control stream holds {len(entries)} {PKGINFO_MEMBER_NAME} members, "
            "expected exactly 1"
        )
    pkginfo = entries[0]
    if not pkginfo.regular or pkginfo.data is None:
        raise VerificationError(f"{PKGINFO_MEMBER_NAME} is not a regular file")

    lines = [line for line in pkginfo.data.split(b"\n") if _DATAHASH_LINE_RE.match(line)]
    if not lines:
        raise VerificationError(f"{PKGINFO_MEMBER_NAME} has no datahash line")
    if len(lines) > 1:
        raise VerificationError(
            f"{PKGINFO_MEMBER_NAME} has {len(lines)} datahash lines, expected exactly 1"
        )
    match = _DATAHASH_VALUE_RE.fullmatch(lines[0])
    if match is None:
        raise VerificationError(
            f"{PKGINFO_MEMBER_NAME} datahash line is not "
            "`datahash = <64 lowercase hexadecimal digits>`"
        )
    return match.group(1).decode("ascii")


def _verify_apk(data: bytes, record: IndexRecord) -> VerifiedApk:
    """The work of verify_apk(), without the package name in its errors."""
    # Step 1: find the end of the signature and control streams. The signature
    # content is dropped unread: it is not a source of trust (9.7).
    _, signature_end = _apk_inflate(data, 0, 1, "signature")
    control_tar, control_end = _apk_inflate(data, signature_end, 2, "control")
    if control_end >= len(data):
        raise VerificationError(
            f"holds 2 gzip stream(s), expected exactly {APK_STREAM_COUNT}"
        )

    # Step 2: control checksum, from the compressed bytes (9.3).
    control_compressed = memoryview(data)[signature_end:control_end]
    control_checksum = "Q1" + base64.b64encode(
        hashlib.sha1(control_compressed).digest()
    ).decode("ascii")
    if control_checksum != record.C:
        raise VerificationError(
            "control checksum mismatch: the SHA-1 of the control stream "
            "does not match the C: field of the index record"
        )

    # Step 3: only the authenticated control tar is parsed (9.4).
    datahash = _pkginfo_datahash(control_tar)

    # Step 4: data hash over the compressed remainder, before it is inflated
    # (9.5, 9.6). Bytes after the third stream make this hash differ.
    if hashlib.sha256(memoryview(data)[control_end:]).hexdigest() != datahash:
        raise VerificationError(
            "datahash mismatch: the SHA-256 of the data stream "
            "does not match the datahash of .PKGINFO"
        )

    # Step 5: both checks passed. The remainder must be exactly one complete
    # gzip stream (9.1); a package whose datahash covers a fourth stream or
    # trailing bytes is refused here.
    data_tar, data_end = _apk_inflate(data, control_end, APK_STREAM_COUNT, "data")
    if data_end != len(data):
        raise VerificationError(f"has bytes after gzip stream {APK_STREAM_COUNT}")
    return VerifiedApk(data_stream_tar=data_tar)


def verify_apk(apk_bytes: bytes, record: IndexRecord) -> VerifiedApk:
    """Verify an Apk_File against its Index_Record (requirement 9).

    `apk_bytes` is the whole `.apk` file and `record` the record of the
    verified index that names it. The file is accepted only if it holds exactly
    three complete gzip streams (signature, control, data) and no byte after
    the third, and:

    * `Q1` plus the base64 of the SHA-1 of the compressed control stream equals
      `record.C`;
    * the control tar holds exactly one `.PKGINFO` with exactly one line
      `datahash = <64 lowercase hex digits>`;
    * the SHA-256 of the compressed data stream equals that datahash.

    The signature stream is checked only for being a complete gzip stream; its
    content is not used. The control checksum is checked before the datahash,
    and the data stream is not inflated, nor its tar parsed, until both match.

    Returns a VerifiedApk that holds the data stream's tar, inflated from the
    same in-memory bytes that were hashed; changing a file on disk afterwards
    changes nothing. Raises VerificationError for any failure. The message
    starts `apk '<name>-<version>': ` (the name is escaped with ascii()) and
    names the failed check; it holds no byte of the file and no digest. Raises
    TypeError if `apk_bytes` is not a bytes-like object.
    """
    if not isinstance(apk_bytes, (bytes, bytearray, memoryview)):
        raise TypeError(f"apk_bytes must be bytes-like, not {type(apk_bytes).__name__}")
    snapshot = bytes(apk_bytes)  # immutable: what is hashed is what is inflated
    try:
        return _verify_apk(snapshot, record)
    except VerificationError as exc:
        raise VerificationError(
            f"apk {_shown(f'{record.P}-{record.V}', 120)}: {exc}"
        ) from None


# ---------------------------------------------------------------------------
# Safe member extraction (requirement 10; design DD-1; requirement 16.6)
# ---------------------------------------------------------------------------
#
# extract_member() is the one function that writes archive members below a
# Destination_Root. Every tar this pipeline unpacks (the minirootfs, each apk's
# Data_Stream, the kernel package) goes through it, and so does the host-tree
# overlay copy, which builds Member values from a directory walk instead of a
# tar. It lives in this module only because Requirement 2.1 makes `alpine` the
# one module the other scripts may import (DD-1).
#
# What it guarantees, and how:
#
#   * No write, read or removal ever goes through a symlink. The root is opened
#     with O_NOFOLLOW, and every path component after it is looked at with
#     lstat and entered with openat(O_NOFOLLOW | O_DIRECTORY) from the fd of
#     the component before it. A symlink ancestor (pointing outside, inside or
#     nowhere, made by this run or an earlier one) is an ExtractionError. A
#     leaf symlink is replaced by unlinking it, never by writing through it.
#   * Names are checked as text before anything is touched (absolute, `..`,
#     empty or `.` components, NUL, components over 255 bytes), so a member
#     with a bad name writes nothing.
#   * Two names in one directory that differ only by case or Unicode
#     normalization are refused (a Collision). The check reads the real
#     directory (os.listdir on the directory fd), so it needs no memory of
#     earlier members and works for a second archive extracted into the same
#     root, for a fresh process, and on a case-insensitive file system, where
#     lstat("A") would otherwise find an existing "a" and the extractor would
#     replace it.
#   * Owner and group are never changed and no extended attribute is written.
#
# Read-only directories (requirement 10.10 and 16.6). A directory member with a
# mode such as 0555 must not stop a member below it, or a later archive, from
# being written. So extraction keeps every directory it touches owner-rwx and
# records the mode each directory is supposed to end with. After the last
# member of the last archive (and the overlay copies), the caller calls
# apply_directory_modes(dest_root) once. The record is kept per Destination_Root
# (keyed by the root's device and inode) in memory, so two archives extracted
# into one root in sequence behave as one tree. A directory that an earlier
# process left read-only on disk is widened when it is entered and restored by
# that pass in the same way. Each recorded entry also remembers the inode of
# the directory it was recorded for, so state that is left over from a deleted
# tree is never applied to a different directory.

MEMBER_KINDS = ("file", "dir", "symlink", "link")

_MODE_MASK = 0o7777  # the permission bits a member may carry (10.10)
_OWNER_RWX = 0o700
_IMPLICIT_DIR_MODE = 0o755  # a directory that is created because a member lies below it (10.4)
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
# What open(O_NOFOLLOW | O_DIRECTORY) reports for a symlink or a non-directory;
# it differs between systems.
_NOFOLLOW_ERRNOS = (errno.ELOOP, errno.EMLINK, errno.ENOTDIR)


@dataclass(frozen=True)
class Member:
    """One archive member in the form extract_member() takes.

    name      the member's path as the archive spells it (untrusted).
    kind      "file", "dir", "symlink" or "link" (a hard link). Anything else
              is refused by extract_member().
    mode      permission bits; only `mode & 0o7777` is used, for files and
              directories. Ignored for symlinks.
    linkname  for "symlink": the target text, kept unchanged. For "link": the
              name of the member that the hard link designates, spelled as the
              archive spells it (it is normalized like `name`).
    size      for "file": the number of bytes the member declares.
    reader    for "file": a function that returns the member's bytes. It is
              called once, before the tree is touched. `None` means no bytes
              (valid only with size 0).
    """

    name: str
    kind: str
    mode: int = 0o644
    linkname: str = ""
    size: int = 0
    reader: Callable[[], bytes] | None = None


def _ascii_name(value: object, limit: int = 1000) -> str:
    """`value` in its ascii() form for an error message, cut at `limit` characters.

    Names come from archives, so control characters and non-ASCII text must
    appear escaped (10.13).
    """
    text = ascii(value)
    return text if len(text) <= limit else text[:limit] + "..."


# -- names ------------------------------------------------------------------


def _split_member_name(name: object, what: str) -> tuple[str, ...]:
    """Normalize an archive name into its path components (requirement 10.1).

    Every leading `./` and every trailing `/` is removed. A name that is then
    empty or `.` returns () and the caller skips the member. Raises
    ExtractionError, naming `what` and the escaped name, for a name that is not
    text, holds a NUL byte, is absolute, or has an empty component, a `..`
    component, a `.` component or a component longer than 255 bytes.
    """
    if not isinstance(name, str):
        raise ExtractionError(f"{what} is not text: {_ascii_name(name)}")
    if "\x00" in name:
        raise ExtractionError(f"{what} {_ascii_name(name)} holds a NUL byte")
    start = 0
    while name.startswith("./", start):
        start += 2
    text = name[start:]
    if text.startswith("/"):  # checked before the trailing slashes go, so "/" is absolute
        raise ExtractionError(f"{what} {_ascii_name(name)} is an absolute path")
    text = text.rstrip("/")
    if text in ("", "."):
        return ()
    parts = tuple(text.split("/"))
    for part in parts:
        if part == "":
            raise ExtractionError(f"{what} {_ascii_name(name)} holds an empty path component")
        if part in (".", ".."):
            raise ExtractionError(
                f"{what} {_ascii_name(name)} holds a '{part}' path component"
            )
        try:
            length = len(part.encode("utf-8", "surrogateescape"))
        except UnicodeEncodeError:
            raise ExtractionError(
                f"{what} {_ascii_name(name)} cannot be written as a file name"
            ) from None
        if length > NAME_MAX_BYTES:
            raise ExtractionError(
                f"{what} {_ascii_name(name)} holds a component longer than "
                f"{NAME_MAX_BYTES} bytes"
            )
    return parts


def _symlink_target(target: object, shown: str) -> str:
    """Check the target text of a symlink member and return it unchanged (10.8)."""
    if not isinstance(target, str) or target == "":
        raise ExtractionError(f"{shown}: the symlink target is empty")
    if "\x00" in target:
        raise ExtractionError(f"{shown}: the symlink target holds a NUL byte")
    try:
        target.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        raise ExtractionError(
            f"{shown}: the symlink target cannot be written as a file name"
        ) from None
    return target


@functools.lru_cache(maxsize=1 << 16)
def _fold_name(name: str) -> str:
    """The key under which two names collide: NFC, then case folding, then NFC.

    The last NFC makes the key at least as coarse as "NFC-normalized and
    case-folded forms are equal" (requirement 10.12), because case folding can
    leave text un-normalized. A cache keeps repeated directory scans cheap.
    """
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


def _check_collision(dir_fd: int, name: str) -> None:
    """Raise ExtractionError if `dir_fd` holds an entry that collides with `name`.

    A collision is a different name with the same _fold_name() key. The same
    name is not one: that entry is simply replaced or entered.
    """
    key = _fold_name(name)
    for other in os.listdir(dir_fd):  # the fd form: reads this very directory
        if other != name and _fold_name(other) == key:
            raise ExtractionError(
                f"names {_ascii_name(name)} and {_ascii_name(other)} collide in one "
                "directory: they differ only by case or Unicode normalization"
            )


# -- the root and the recorded directory modes -------------------------------


class _RootState:
    """What extraction remembers about one Destination_Root.

    `modes` maps a directory's path components to (device, inode, mode): the
    directory the entry was recorded for, and the mode it must end with.
    `checked` maps the path of a directory that was entered or created to its
    (device, inode). It means "the name of this directory was compared with its
    siblings and no sibling collides with it", so a later member below it does
    not read the parent directory again. The fact is used only while lstat
    still reports the same inode, and it never skips the symlink checks.
    """

    __slots__ = ("modes", "checked")

    def __init__(self) -> None:
        self.modes: dict[tuple[str, ...], tuple[int, int, int]] = {}
        self.checked: dict[tuple[str, ...], tuple[int, int]] = {}


_ROOT_STATES: dict[tuple[int, int], _RootState] = {}


def _record_mode(
    state: _RootState,
    path: tuple[str, ...],
    info: os.stat_result,
    mode: int,
    *,
    replace: bool,
) -> None:
    """Record the mode that directory `path` must end with.

    A directory member passes replace=True: the last member that names a
    directory wins. A directory that was only widened so that it could be
    entered passes replace=False, which keeps an earlier entry for the same
    directory and records the mode the directory had on entry otherwise.
    """
    old = state.modes.get(path)
    if replace or old is None or old[:2] != (info.st_dev, info.st_ino):
        state.modes[path] = (info.st_dev, info.st_ino, mode)


def _open_root(dest_root: str) -> tuple[int, _RootState]:
    """Open the Destination_Root and return (fd, its state) (requirement 10.4).

    Raises ExtractionError if the root is missing, is a symlink or is not a
    directory. The caller closes the fd. A trailing `/` is dropped first,
    because `link/` would otherwise be followed.
    """
    path = os.fsdecode(os.fspath(dest_root)).rstrip("/") or "/"
    shown = _ascii_name(path)
    try:
        info = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        raise ExtractionError(f"destination root {shown} does not exist") from None
    if stat.S_ISLNK(info.st_mode):
        raise ExtractionError(f"destination root {shown} is a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise ExtractionError(f"destination root {shown} is not a directory")
    try:
        fd = os.open(path, _DIR_OPEN_FLAGS)
    except OSError as exc:
        if exc.errno in _NOFOLLOW_ERRNOS:
            raise ExtractionError(
                f"destination root {shown} changed while it was opened"
            ) from None
        raise
    try:
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise ExtractionError(f"destination root {shown} changed while it was opened")
    except BaseException:
        os.close(fd)
        raise
    key = (opened.st_dev, opened.st_ino)
    state = _ROOT_STATES.get(key)
    if state is None:
        state = _ROOT_STATES[key] = _RootState()
    return fd, state


# -- walking and creating directories ----------------------------------------


def _lstat_at(dir_fd: int, name: str) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _chmod_dir(parent_fd: int, name: str, mode: int) -> None:
    """chmod the directory `name` of `parent_fd` without following a symlink."""
    try:
        os.chmod(name, mode, dir_fd=parent_fd, follow_symlinks=False)
    except NotImplementedError:  # no fchmodat(AT_SYMLINK_NOFOLLOW) on this system
        fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
        try:
            os.fchmod(fd, mode)
        finally:
            os.close(fd)


def _open_dir(
    parent_fd: int, name: str, shown: str, expect: os.stat_result | None = None
) -> int:
    """Open the real directory `name` of `parent_fd`, never following a symlink.

    With `expect` (the lstat result the decision was based on), the opened
    directory must be that very directory. Raises ExtractionError if a symlink
    or a different entry took its place in the meantime.
    """
    try:
        fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno in _NOFOLLOW_ERRNOS:
            raise ExtractionError(
                f"{shown}: path component {_ascii_name(name)} changed while it was entered"
            ) from None
        raise
    try:
        opened = os.fstat(fd)
        if not stat.S_ISDIR(opened.st_mode) or (
            expect is not None
            and (opened.st_dev, opened.st_ino) != (expect.st_dev, expect.st_ino)
        ):
            raise ExtractionError(
                f"{shown}: path component {_ascii_name(name)} changed while it was entered"
            )
    except BaseException:
        os.close(fd)
        raise
    return fd


def _create_dir(parent_fd: int, name: str, mode: int, shown: str) -> int:
    """Create the directory `name` with exactly `mode` (whatever the umask) and open it."""
    os.mkdir(name, mode, dir_fd=parent_fd)
    fd = _open_dir(parent_fd, name, shown)
    try:
        os.fchmod(fd, mode)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _enter_existing_dir(
    parent_fd: int,
    name: str,
    info: os.stat_result,
    path: tuple[str, ...],
    state: _RootState,
    shown: str,
) -> int:
    """Open an existing real directory, widening it to owner-rwx if it lacks that.

    `info` is its lstat result. A directory that is widened has the mode it had
    recorded, so that apply_directory_modes() restores it.
    """
    perm = stat.S_IMODE(info.st_mode)
    if perm & _OWNER_RWX != _OWNER_RWX:
        _record_mode(state, path, info, perm, replace=False)
        _chmod_dir(parent_fd, name, perm | _OWNER_RWX)
    return _open_dir(parent_fd, name, shown, expect=info)


def _descend(
    root_fd: int,
    state: _RootState,
    parts: tuple[str, ...],
    *,
    create: bool,
    shown: str,
) -> int:
    """Return a new fd for the directory `parts` below the root, one component at a time.

    Each component is checked for a Collision, then looked at with lstat: a
    symlink or a non-directory is an ExtractionError (10.3, 10.4). A missing
    component is created with mode 0755 when `create` is true and is an
    ExtractionError otherwise. The caller closes the returned fd.
    """
    fd = os.dup(root_fd)
    fresh = False  # True once a directory was created here: everything below it is empty
    try:
        for index, name in enumerate(parts):
            path = parts[: index + 1]
            info = None
            if not fresh:
                info = _lstat_at(fd, name)
                if info is None or state.checked.get(path) != (info.st_dev, info.st_ino):
                    _check_collision(fd, name)
            if info is None:
                if not create:
                    raise ExtractionError(
                        f"{shown}: {_ascii_name('/'.join(path))} does not exist"
                    )
                nxt = _create_dir(fd, name, _IMPLICIT_DIR_MODE, shown)
                fresh = True
            elif stat.S_ISLNK(info.st_mode):
                raise ExtractionError(
                    f"{shown}: {_ascii_name('/'.join(path))} is a symlink; "
                    "refusing to extract through it"
                )
            elif not stat.S_ISDIR(info.st_mode):
                raise ExtractionError(
                    f"{shown}: {_ascii_name('/'.join(path))} exists and is not a directory"
                )
            else:
                nxt = _enter_existing_dir(fd, name, info, path, state, shown)
            try:
                made = os.fstat(nxt)
                state.checked[path] = (made.st_dev, made.st_ino)
            except BaseException:
                os.close(nxt)
                raise
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


# -- the four member kinds ----------------------------------------------------


def _member_bytes(member: Member, shown: str) -> bytes:
    """Return the bytes of a file member and check them against its declared size (10.6)."""
    size = member.size
    if not isinstance(size, int) or size < 0:
        raise ExtractionError(f"{shown}: the declared size {_ascii_name(size)} is invalid")
    data = b"" if member.reader is None else member.reader()
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ExtractionError(f"{shown}: the member's reader did not return bytes")
    if len(data) != size:
        raise ExtractionError(
            f"{shown}: the member yields {len(data)} bytes but declares {size}"
        )
    return bytes(data)


def _write_file(parent_fd: int, name: str, data: bytes, mode: int) -> None:
    """Create the file `name` exclusively, without following a symlink, and write `data`.

    The mode is applied after the write, so a read-only member can still be
    written. A failure removes the partial file.
    """
    fd = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=parent_fd,
    )
    try:
        view = memoryview(data)
        while len(view):
            view = view[os.write(fd, view) :]
        os.fchmod(fd, mode)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(name, dir_fd=parent_fd)
        except OSError:
            pass
        raise
    os.close(fd)


def _read_all(fd: int) -> bytes:
    chunks = []
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)


def _read_link_source(
    root_fd: int, state: _RootState, parts: tuple[str, ...], shown: str
) -> bytes:
    """Return the bytes of the regular file that a hard link member designates (10.9).

    The file must exist below the root, must be a regular file, and no
    component of its path may be a symlink. It is read without following a
    symlink and before anything is written, so the copy that follows shares no
    inode with it (link count 1).
    """
    parent_fd = _descend(root_fd, state, parts[:-1], create=False, shown=shown)
    try:
        name = parts[-1]
        source = _ascii_name("/".join(parts))
        _check_collision(parent_fd, name)
        info = _lstat_at(parent_fd, name)
        if info is None:
            raise ExtractionError(f"{shown}: hard link source {source} does not exist")
        if stat.S_ISLNK(info.st_mode):
            raise ExtractionError(
                f"{shown}: hard link source {source} is a symlink, not a regular file"
            )
        if not stat.S_ISREG(info.st_mode):
            raise ExtractionError(
                f"{shown}: hard link source {source} is not a regular file"
            )
        try:
            fd = os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd
            )
        except PermissionError:
            raise ExtractionError(
                f"{shown}: hard link source {source} cannot be read"
            ) from None
        except OSError as exc:
            if exc.errno in _NOFOLLOW_ERRNOS:
                raise ExtractionError(
                    f"{shown}: hard link source {source} changed while it was read"
                ) from None
            raise
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
                info.st_dev,
                info.st_ino,
            ):
                raise ExtractionError(
                    f"{shown}: hard link source {source} changed while it was read"
                )
            return _read_all(fd)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _extract_directory(
    parent_fd: int,
    name: str,
    info: os.stat_result | None,
    path: tuple[str, ...],
    mode: int,
    state: _RootState,
    shown: str,
) -> None:
    """Create or accept the directory `name` and record the mode it must end with (10.7, 10.10).

    `info` is the lstat result of the destination, None if it is absent. The
    directory stays owner-rwx until apply_directory_modes(), so that members
    below it can still be written.
    """
    if info is None:
        fd = _create_dir(parent_fd, name, _OWNER_RWX, shown)
    elif stat.S_ISLNK(info.st_mode):
        raise ExtractionError(
            f"{shown}: the destination is an existing symlink; refusing to replace or enter it"
        )
    elif not stat.S_ISDIR(info.st_mode):
        raise ExtractionError(f"{shown}: the destination exists and is not a directory")
    else:
        fd = _enter_existing_dir(parent_fd, name, info, path, state, shown)
    try:
        _record_mode(state, path, os.fstat(fd), mode, replace=True)
        os.fchmod(fd, mode | _OWNER_RWX)
    finally:
        os.close(fd)


def extract_member(dest_root: str, member: Member) -> None:
    """Write one archive member below `dest_root` and nowhere else (requirement 10).

    `dest_root` must be an existing real directory (not a symlink). Names are
    normalized (leading `./` and trailing `/` removed; a name that is then empty
    or `.` is skipped) and refused if absolute or if they hold `..`, `.`, an
    empty component, a NUL byte or a component over 255 bytes. Missing ancestor
    directories are created with mode 0755.

    * "file": an existing file or symlink at the destination is unlinked
      (never followed), the new file is created exclusively without following a
      symlink, and exactly `member.size` bytes are written, then `mode & 0o7777`
      is applied. A member that yields other than `size` bytes, or a destination
      that is an existing directory, is an error and nothing is removed.
    * "dir": created, or an existing real directory is accepted. Its final mode
      is recorded; see apply_directory_modes().
    * "symlink": created with the target text unchanged (absolute and dangling
      targets included). An empty or NUL-holding target, or an existing
      directory at the destination, is an error. The link is never followed.
    * "link" (hard link): `linkname` is normalized like a name and must name an
      existing regular file below the root with no symlink on its path. An
      independent copy with the member's mode is written (link count 1).

    Raises ExtractionError for a type other than these four, an existing
    symlink or non-directory ancestor (whatever it points at, whoever made it),
    a Collision with another name in the same directory (the message names
    both), and the cases above. Names from the archive appear in messages only
    in their ascii() form. OSError propagates for operating-system failures.
    Owner and group are not changed and no extended attribute is written.
    """
    kind = member.kind
    if kind not in MEMBER_KINDS:
        raise ExtractionError(
            f"member {_ascii_name(member.name)} has unsupported type {_ascii_name(kind)}; "
            f"only {', '.join(MEMBER_KINDS)} are accepted"
        )
    parts = _split_member_name(member.name, "member name")
    if not parts:
        return
    shown = f"member {_ascii_name(member.name)}"
    source_parts: tuple[str, ...] = ()
    target = ""
    if kind == "link":
        source_parts = _split_member_name(member.linkname, "hard link name")
        if not source_parts:
            raise ExtractionError(
                f"{shown}: the hard link names the destination root, not a regular file"
            )
    elif kind == "symlink":
        target = _symlink_target(member.linkname, shown)
    mode = member.mode & _MODE_MASK

    root_fd, state = _open_root(dest_root)
    try:
        data = b""
        if kind == "file":
            data = _member_bytes(member, shown)  # before anything is created (10.6)
        elif kind == "link":
            data = _read_link_source(root_fd, state, source_parts, shown)

        parent_fd = _descend(root_fd, state, parts[:-1], create=True, shown=shown)
        try:
            name = parts[-1]
            _check_collision(parent_fd, name)
            info = _lstat_at(parent_fd, name)
            if kind == "dir":
                _extract_directory(parent_fd, name, info, parts, mode, state, shown)
                return
            if info is not None:
                if stat.S_ISDIR(info.st_mode):
                    raise ExtractionError(
                        f"{shown}: the destination is an existing directory; "
                        "refusing to replace it"
                    )
                os.unlink(name, dir_fd=parent_fd)  # a symlink is unlinked, not followed
            if kind == "symlink":
                os.symlink(target, name, dir_fd=parent_fd)
            else:
                _write_file(parent_fd, name, data, mode)
        finally:
            os.close(parent_fd)
    finally:
        os.close(root_fd)


def apply_directory_modes(dest_root: str) -> None:
    """Give every directory the mode of the last member that named it (requirement 16.6).

    Call this once, after the last member of the last archive and after the
    overlay copies. extract_member() keeps directories owner-rwx while it works,
    so that a directory member with mode 0555 does not block a member below it
    or a later archive; this pass sets the recorded modes, deepest directory
    first, and forgets the record for `dest_root`. A directory that an earlier
    process left read-only, and that extraction had to widen, is restored to the
    mode it had. An entry whose directory is gone, was replaced by something
    else, or is no longer the directory it was recorded for is left alone, and
    nothing is followed through a symlink. Raises ExtractionError if the root
    is missing, a symlink or not a directory.
    """
    root_fd, _ = _open_root(dest_root)
    try:
        opened = os.fstat(root_fd)
        state = _ROOT_STATES.pop((opened.st_dev, opened.st_ino), None)
        if state is None:
            return
        for path in sorted(state.modes, key=lambda item: (-len(item), item)):
            device, inode, mode = state.modes[path]
            _apply_one_mode(root_fd, path, device, inode, mode)
    finally:
        os.close(root_fd)


def _apply_one_mode(
    root_fd: int, path: tuple[str, ...], device: int, inode: int, mode: int
) -> None:
    fd = os.dup(root_fd)
    try:
        for name in path:
            try:
                nxt = os.open(name, _DIR_OPEN_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                return
            except OSError as exc:
                if exc.errno in _NOFOLLOW_ERRNOS:
                    return  # replaced by a symlink or a file; not ours any more
                raise
            os.close(fd)
            fd = nxt
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) == (device, inode):
            os.fchmod(fd, mode)
    finally:
        os.close(fd)


# -- tar to members -----------------------------------------------------------

_TAR_TYPE_NAMES = {
    tarfile.CHRTYPE: "character device",
    tarfile.BLKTYPE: "block device",
    tarfile.FIFOTYPE: "FIFO",
    tarfile.CONTTYPE: "contiguous file",
    tarfile.GNUTYPE_SPARSE: "sparse file",
}


def _member_from_tarinfo(info: tarfile.TarInfo, view: memoryview) -> Member:
    mode = info.mode & _MODE_MASK
    kind = info.type
    if kind in (tarfile.REGTYPE, tarfile.AREGTYPE):
        start, size = info.offset_data, info.size

        def reader(start: int = start, size: int = size) -> bytes:
            return bytes(view[start : start + size])  # shorter than size if the tar is cut

        return Member(info.name, "file", mode, size=size, reader=reader)
    if kind == tarfile.DIRTYPE:
        return Member(info.name, "dir", mode)
    if kind == tarfile.SYMTYPE:
        return Member(info.name, "symlink", mode, linkname=info.linkname)
    if kind == tarfile.LNKTYPE:
        return Member(info.name, "link", mode, linkname=info.linkname)
    described = _TAR_TYPE_NAMES.get(kind, f"type {_ascii_name(kind)}")
    raise ExtractionError(
        f"member {_ascii_name(info.name)} is a {described}; "
        "only files, directories, symlinks and hard links are accepted"
    )


def members_from_tar(tar_bytes: bytes) -> list[Member]:
    """Convert a tar held in memory into Members, in archive order (requirement 10).

    This is the one converter that fetch-kernel.py and build-rootfs.py share. It
    never calls TarFile.extract() or extractall(): a regular member's reader just
    slices the tar bytes. Every member is converted before the list is returned,
    so a tar that holds a device, a FIFO or any other unsupported type, or that
    cannot be read or is cut short, raises ExtractionError before anything has
    been extracted. An end-of-archive marker is not required (apk streams have
    none), and zero bytes are an empty archive. Names are returned as the archive spells them; extract_member()
    normalizes and checks them. Raises TypeError if `tar_bytes` is not
    bytes-like.
    """
    if not isinstance(tar_bytes, (bytes, bytearray, memoryview)):
        raise TypeError(f"tar_bytes must be bytes-like, not {type(tar_bytes).__name__}")
    data = tar_bytes if isinstance(tar_bytes, bytes) else bytes(tar_bytes)
    view = memoryview(data)
    members: list[Member] = []
    if not data:
        return members  # a package with no files can have a data stream of zero bytes
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for info in archive:
                members.append(_member_from_tarinfo(info, view))
    except (tarfile.TarError, EOFError, ValueError) as exc:
        raise ExtractionError(
            f"not a readable tar archive ({type(exc).__name__})"
        ) from None
    return members
