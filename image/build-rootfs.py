"""build-rootfs.py - build the ext4 root file system image of the airlock guest.

Reads  the PINS file (image/pins/PINS), the verified `main` and `community`
indexes, the pinned minirootfs and the packages that the resolver chooses.
Writes Cache_Dir/rootfs/ (the assembled tree) and the image (default
Cache_Dir/rootfs.img).

The tree is built from the minirootfs and then from the verified packages in
sorted order, each member written through alpine.extract_member(). No
extracted script, trigger or hook is run. The image is made by Homebrew
mke2fs -d as the current user: no mount, no root privilege.
Host only. Reads and writes only below Cache_Dir, the --out path and the
sources named by --store and --extra.

Usage: build-rootfs.py [--pkg NAME]... [--store DIR] [--extra SRC DEST]...
                       [--size-gb N] [--out PATH] [--cache DIR] [--pins FILE]
       build-rootfs.py --help
Exit status: 0 success, 1 failure, 2 usage error.
"""

import argparse
import hashlib
import os
import re
import stat
import subprocess
import sys

import alpine

PROG = "build-rootfs.py"

MKE2FS = "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs"
FSCK_EXT4 = "/opt/homebrew/opt/e2fsprogs/sbin/fsck.ext4"

# Package names for the resolver only; none of them is run as a command.
DEFAULT_PACKAGE_LIST = (
    "alpine-baselayout",
    "busybox",
    "musl",
    "ca-certificates-bundle",
    "nodejs",
    "npm",
    "python3",
    "py3-pip",
    "composer",
    "git",
)

STORE_GUEST_PATH = "/opt/pnpm-store"
GIB = 1073741824
SIZE_GB_DEFAULT = 3
SIZE_GB_MIN = 1
SIZE_GB_MAX = 64

PACKAGE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:-]*")
SIZE_RE = re.compile(r"[0-9]{1,8}")
FORBIDDEN_GUEST_ROOTS = ("proc", "sys", "dev", "workspace")

# Directories every image holds, with the mode a missing one is created with.
STANDARD_DIRECTORIES = (
    ("workspace", 0o755),
    ("proc", 0o755),
    ("sys", 0o755),
    ("dev", 0o755),
    ("tmp", 0o1777),
    ("root", 0o700),
)


class ResolutionError(Exception):
    """The requested packages cannot be resolved to one set of index records."""


class AssemblyError(Exception):
    """The root file system tree or the image cannot be built."""


def _shown(text: object, limit: int = 200) -> str:
    """`text` in ascii() form, cut to `limit` characters, for an error message."""
    shown = ascii(text)
    return shown if len(shown) <= limit else shown[:limit] + "..."


# ---------------------------------------------------------------------------
# Options (requirement 14, criteria 1 to 5)
# ---------------------------------------------------------------------------


def package_name(text: str) -> str:
    """argparse type of --pkg: a package name or a provided token."""
    if PACKAGE_NAME_RE.fullmatch(text) is None:
        raise argparse.ArgumentTypeError(
            f"{_shown(text)} is not a package name (it must match {PACKAGE_NAME_RE.pattern})"
        )
    return text


def size_gb(text: str) -> int:
    """argparse type of --size-gb: a decimal integer from 1 to 64 (leading zeros allowed)."""
    if SIZE_RE.fullmatch(text) is None or not SIZE_GB_MIN <= int(text) <= SIZE_GB_MAX:
        raise argparse.ArgumentTypeError(
            f"{_shown(text)} is not a decimal integer from {SIZE_GB_MIN} to {SIZE_GB_MAX}"
        )
    return int(text)


def _path_argument(text: str) -> str:
    if not text or "\x00" in text:
        raise argparse.ArgumentTypeError("the path must not be empty and must not hold a NUL byte")
    return text


def guest_destination_problem(dest: str) -> str | None:
    """Why `dest` is not an acceptable --extra destination, or None when it is."""
    if not dest.startswith("/") or "\x00" in dest:
        return "must be an absolute path"
    if dest == "/":
        return "must not be /"
    parts = dest[1:].split("/")
    if any(part in ("", ".", "..") for part in parts):
        return "must not hold an empty, . or .. component"
    if parts[0] in FORBIDDEN_GUEST_ROOTS:
        return f"must not be /{parts[0]} or below it"
    return None


def source_problem(path: str, *, directory_only: bool) -> str | None:
    """Why `path` is not an acceptable --store or --extra source, or None when it is."""
    try:
        info = os.lstat(path)
    except OSError:
        return "does not exist"
    if stat.S_ISLNK(info.st_mode):
        return "is a symlink"
    if stat.S_ISDIR(info.st_mode):
        return None
    if not directory_only and stat.S_ISREG(info.st_mode):
        return None
    return "is not a real directory" if directory_only else "is not a real file or directory"


def build_parser() -> argparse.ArgumentParser:
    here = os.path.dirname(os.path.realpath(__file__))
    parser = argparse.ArgumentParser(
        prog=PROG,
        allow_abbrev=False,
        description="Build the ext4 root file system image of the airlock guest.",
    )
    parser.add_argument("--pkg", metavar="NAME", action="append", type=package_name, default=[],
                        help="add an apk package or provided token (repeatable)")
    parser.add_argument("--store", metavar="DIR", type=_path_argument,
                        help="host directory copied to /opt/pnpm-store")
    parser.add_argument("--extra", nargs=2, metavar=("SRC", "DEST"), action="append", default=[],
                        help="host file or directory SRC copied to the guest path DEST (repeatable)")
    parser.add_argument("--size-gb", metavar="N", type=size_gb, default=SIZE_GB_DEFAULT,
                        help="image size in GiB, 1 to 64 (default: 3)")
    parser.add_argument("--out", metavar="PATH", type=_path_argument,
                        help="image path (default: rootfs.img in the cache directory)")
    parser.add_argument("--cache", metavar="DIR", type=_path_argument,
                        default=alpine.default_cache_dir(__file__),
                        help="cache directory (default: the cache directory beside this script)")
    parser.add_argument("--pins", metavar="FILE", type=_path_argument,
                        default=os.path.join(here, "pins", "PINS"),
                        help="PINS file (default: pins/PINS beside this script)")
    return parser


def parse_options(argv: list[str]) -> argparse.Namespace:
    """Parse and check the options; exit 2 (through the parser) on any problem."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.store is not None:
        problem = source_problem(args.store, directory_only=True)
        if problem:
            parser.error(f"--store {_shown(args.store)} {problem}")
    for source, dest in args.extra:
        problem = source_problem(source, directory_only=False)
        if problem:
            parser.error(f"--extra source {_shown(source)} {problem}")
        problem = guest_destination_problem(dest)
        if problem:
            parser.error(f"--extra destination {_shown(dest)} {problem}")
    if args.out is None:
        args.out = os.path.join(args.cache, "rootfs.img")  # its parent is created with the cache
    elif os.path.isdir(args.out):
        parser.error(f"--out {_shown(args.out)} is a directory")
    elif not os.path.isdir(os.path.dirname(args.out) or "."):
        parser.error(f"--out {_shown(args.out)}: the parent directory does not exist")
    return args


def check_toolchain() -> None:
    """Require mke2fs to be an executable regular file (before anything is fetched)."""
    try:
        usable = stat.S_ISREG(os.stat(MKE2FS).st_mode) and os.access(MKE2FS, os.X_OK)
    except OSError:
        usable = False
    if not usable:
        raise AssemblyError(f"{MKE2FS} is missing or not executable; run: brew install e2fsprogs")


# ---------------------------------------------------------------------------
# Minirootfs check (requirement 14, criteria 8 to 11)
# ---------------------------------------------------------------------------


def verify_minirootfs(data: bytes, expected_sha256: str) -> bytes:
    """Return `data` if its SHA-256 digest equals `expected_sha256`, else raise VerificationError."""
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256:
        raise alpine.VerificationError(
            f"SHA-256 digest {digest} differs from MINIROOTFS_SHA256 {expected_sha256}"
        )
    return data


def minirootfs_tar(data: bytes) -> bytes:
    """Inflate the verified minirootfs: one complete gzip stream, up to the Decompress_Cap."""
    content, end = alpine._inflate_gzip_stream(data, 0)
    if end != len(data):
        raise alpine.VerificationError("the minirootfs has bytes after its gzip stream")
    return content


# ---------------------------------------------------------------------------
# Dependency resolution (requirement 15)
# ---------------------------------------------------------------------------

REPOSITORY_ORDER = ("main", "community")


def strip_version(token: str) -> str:
    """`token` without its version part: cut at the first of `=`, `<`, `>` and `~`."""
    for index, char in enumerate(token):
        if char in "=<>~":
            return token[:index]
    return token


def _provides_map(main: list, community: list) -> dict[str, list[tuple[int, alpine.IndexRecord]]]:
    provides: dict[str, list[tuple[int, alpine.IndexRecord]]] = {}
    for rank, records in enumerate((main, community)):
        for record in records:
            tokens = {record.P} | {strip_version(token) for token in record.p}
            for token in tokens:
                provides.setdefault(token, []).append((rank, record))
    return provides


def _choose(token: str, candidates: list[tuple[int, alpine.IndexRecord]]) -> tuple[int, alpine.IndexRecord]:
    """The best supplier of `token` by the total order of requirement 15 criterion 4."""
    ordered = sorted(
        candidates,
        key=lambda item: (item[0], 0 if item[1].P == token else 1, -item[1].k, item[1].P.encode("utf-8")),
    )
    if len(ordered) > 1 and (ordered[0][0], ordered[0][1].P) == (ordered[1][0], ordered[1][1].P):
        raise ResolutionError(
            f"ambiguous token {_shown(token)}: more than one record of package "
            f"{_shown(ordered[0][1].P)} in {REPOSITORY_ORDER[ordered[0][0]]} supplies it"
        )
    return ordered[0]


def resolve_closure(packages, main: list, community: list) -> list[tuple[str, alpine.IndexRecord]]:
    """The Closure as (repository, record) pairs in Install_Order.

    Every name of `packages` and every `D:` token of a chosen record is looked
    up in the Provides_Map; a token that starts with `!` is skipped and no
    version comparison is made. Each record appears once and a cycle ends.
    Raises ResolutionError for an unknown token (naming it and the package that
    needs it) and for an ambiguous one.
    """
    provides = _provides_map(main, community)
    chosen: dict[tuple[int, alpine.IndexRecord], None] = {}
    pending = [(name, "the package request") for name in packages]
    while pending:
        token, needed_by = pending.pop()
        if token not in provides:
            raise ResolutionError(f"no package supplies {_shown(token)}, needed by {_shown(needed_by)}")
        item = _choose(token, provides[token])
        if item in chosen:
            continue
        chosen[item] = None
        for dependency in item[1].D:
            if not dependency.startswith("!"):
                pending.append((strip_version(dependency), item[1].P))
    ordered = sorted(chosen, key=lambda item: (item[1].P.encode("utf-8"), item[0]))
    return [(REPOSITORY_ORDER[rank], record) for rank, record in ordered]


def resolve(packages, main: list, community: list) -> list[alpine.IndexRecord]:
    """The Install_Order: the records of resolve_closure() without their repository."""
    return [record for _, record in resolve_closure(packages, main, community)]


def request_list(extra_names) -> list[str]:
    """The Default_Package_List followed by the --pkg names, duplicates removed, order kept."""
    return list(dict.fromkeys((*DEFAULT_PACKAGE_LIST, *extra_names)))


# ---------------------------------------------------------------------------
# Tree assembly (requirement 16)
# ---------------------------------------------------------------------------


def tree_path(cache: str) -> str:
    return os.path.join(cache, "rootfs")


def prepare_tree(cache: str) -> str:
    """Remove an existing Rootfs_Tree (never through a symlink) and create it empty."""
    tree = tree_path(cache)
    if os.path.islink(tree):
        raise AssemblyError(f"{tree} is a symlink; remove it yourself, nothing was removed")
    alpine.remove_tree(tree)
    os.mkdir(tree)
    os.chmod(tree, 0o755)  # exact, whatever the umask
    return tree


def first_component_is_hidden(name: str) -> bool:
    """True if the first path component of the member `name` begins with `.`."""
    while name.startswith("./"):
        name = name[2:]
    return name.split("/", 1)[0].startswith(".")


def extract_archive(tar_bytes: bytes, root: str) -> None:
    """Extract a verified tar below `root`, skipping members whose first component starts with `.`.

    Every member goes through alpine.extract_member(); nothing is executed.
    """
    for member in alpine.members_from_tar(tar_bytes):
        if not first_component_is_hidden(member.name):
            alpine.extract_member(root, member)


def ensure_standard_directories(tree: str) -> None:
    """Create a missing standard directory; refuse one that exists as something else."""
    for name, mode in STANDARD_DIRECTORIES:
        path = os.path.join(tree, name)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            os.mkdir(path)
            os.chmod(path, mode)  # exact, whatever the umask
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise AssemblyError(f"{name} in the root file system exists and is not a real directory")


def _read_descriptor(fd: int, size: int) -> bytes:
    """Read up to size + 1 bytes, so that a file that grew is noticed by the extractor."""
    chunks = []
    remaining = size + 1
    while remaining > 0:
        chunk = os.read(fd, min(remaining, 1 << 20))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def link_stays_inside(directory_parts: tuple[str, ...], target: str) -> bool:
    """True if the relative symlink `target`, resolved lexically from the link's directory, stays inside.

    `directory_parts` are the components of the link's directory below the Overlay_Source.
    """
    if target == "" or target.startswith("/"):
        return False
    stack = list(directory_parts)
    for part in target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                return False
            stack.pop()
        else:
            stack.append(part)
    return True


_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def _copy_entry(fd: int, info: os.stat_result, parts: tuple[str, ...], guest: str, root: str) -> None:
    """Copy the open regular file or directory `fd` (described by `info`) to the guest path `guest`."""
    shown = _shown("/".join(parts) or ".")
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISREG(info.st_mode):
        # A file with several links is copied as an independent file: only its bytes are read.
        alpine.extract_member(
            root,
            alpine.Member(guest, "file", mode, size=info.st_size, reader=lambda: _read_descriptor(fd, info.st_size)),
        )
        return
    if not stat.S_ISDIR(info.st_mode):
        raise AssemblyError(f"overlay entry {shown} is not a file, directory or symlink")
    alpine.extract_member(root, alpine.Member(guest, "dir", mode))
    with os.scandir(fd) as listing:
        entries = sorted(listing, key=lambda entry: os.fsencode(entry.name))
    for entry in entries:
        name = entry.name
        child_parts = parts + (name,)
        child_guest = f"{guest}/{name}"
        child_shown = _shown("/".join(child_parts))
        child = os.lstat(name, dir_fd=fd)
        if stat.S_ISLNK(child.st_mode):
            target = os.readlink(name, dir_fd=fd)
            if not link_stays_inside(parts, target):
                raise AssemblyError(
                    f"overlay symlink {child_shown} points to {_shown(target)}, which is absolute "
                    "or leaves the source"
                )
            alpine.extract_member(root, alpine.Member(child_guest, "symlink", linkname=target))
            continue
        if not (stat.S_ISREG(child.st_mode) or stat.S_ISDIR(child.st_mode)):
            raise AssemblyError(f"overlay entry {child_shown} is not a file, directory or symlink")
        flags = _OPEN_FLAGS | (os.O_DIRECTORY if stat.S_ISDIR(child.st_mode) else 0)
        child_fd = os.open(name, flags, dir_fd=fd)
        try:
            opened = os.fstat(child_fd)
            if (opened.st_dev, opened.st_ino) != (child.st_dev, child.st_ino):
                raise AssemblyError(f"overlay entry {child_shown} changed while it was copied")
            _copy_entry(child_fd, opened, child_parts, child_guest, root)
        finally:
            os.close(child_fd)


def copy_overlay(source: str, root: str, guest_dest: str) -> None:
    """Copy the host file or directory tree `source` to the guest path `guest_dest` below `root`.

    Every entry is written by alpine.extract_member(). Regular files and
    directories keep their low 12 mode bits, a symlink is copied only if its
    target is relative and stays inside `source`, and any other entry raises
    AssemblyError. No symlink is followed and nothing outside `source` is read.
    """
    if not guest_dest.startswith("/") or guest_dest == "/":
        raise AssemblyError(f"overlay destination {_shown(guest_dest)} must be an absolute path other than /")
    guest = guest_dest[1:]
    try:
        fd = os.open(source, _OPEN_FLAGS)
    except OSError as exc:
        raise AssemblyError(f"overlay source {_shown(source)} cannot be opened: {exc.strerror}") from None
    try:
        _copy_entry(fd, os.fstat(fd), (), guest, root)
    finally:
        os.close(fd)


def assemble(cache: str, minirootfs: bytes, apk_streams, overlays) -> str:
    """Build the Rootfs_Tree and return its path.

    `minirootfs` is the inflated minirootfs tar. Phases: extract it and then each tar of `apk_streams` (an
    iterable, read lazily); create the standard directories; copy the overlays
    (pairs of host source and guest path); apply the recorded directory modes
    once; set `tmp` to exactly 1777.
    """
    tree = prepare_tree(cache)
    try:
        extract_archive(minirootfs, tree)
        for tar_bytes in apk_streams:
            extract_archive(tar_bytes, tree)
        ensure_standard_directories(tree)
        for source, dest in overlays:
            copy_overlay(source, tree, dest)
    except BaseException:
        try:
            alpine.apply_directory_modes(tree)  # also drops the extractor's record for this tree
        except (alpine.ExtractionError, OSError):
            pass
        raise
    alpine.apply_directory_modes(tree)
    os.chmod(os.path.join(tree, "tmp"), 0o1777)  # exact, whatever the umask or an archive says
    return tree


# ---------------------------------------------------------------------------
# Image creation (requirement 17)
# ---------------------------------------------------------------------------


def build_mke2fs_argv(tree: str, image: str) -> list[str]:
    """The arguments that follow the mke2fs program path; runs nothing."""
    return ["-q", "-t", "ext4", "-F", "-d", tree, "-E", "root_owner=0:0", "-L", "airlock-root", image]


def run_mke2fs(tree: str, image: str) -> subprocess.CompletedProcess:
    """Run mke2fs as the current user (no shell, no mount, no privilege)."""
    return subprocess.run(
        [MKE2FS, *build_mke2fs_argv(tree, image)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )


def create_image(tree: str, out: str, gigabytes: int) -> None:
    """Make `out` from `tree`: a sparse `<out>.new` of the exact size, mke2fs, then one rename."""
    new = out + ".new"
    alpine.remove_stale(new)
    try:
        fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.ftruncate(fd, gigabytes * GIB)  # sparse: no block is written
            os.fchmod(fd, 0o644)
        finally:
            os.close(fd)
        done = run_mke2fs(tree, new)
        if done.returncode != 0:
            said = (done.stderr or b"").decode("utf-8", "replace").strip().splitlines()
            detail = f": {_shown(said[-1])}" if said else ""
            raise AssemblyError(f"mke2fs ended with status {done.returncode}{detail}")
        os.replace(new, out)  # a symlink at `out` is replaced, never written through
    except BaseException:
        alpine.remove_tree(new)
        raise


# ---------------------------------------------------------------------------
# The whole run
# ---------------------------------------------------------------------------


def apk_streams(cache: str, branch: str, closure):
    """Download and verify each package of the Closure in turn; yield its data tar."""
    for repository, record in closure:
        verified = alpine.fetch_verified(
            cache,
            branch,
            repository,
            f"{record.P}-{record.V}.apk",
            lambda data, record=record: alpine.verify_apk(data, record),
        )
        yield verified.data_stream_tar


def run(args: argparse.Namespace) -> None:
    """All the work after option checking; raises on any failure."""
    check_toolchain()
    pins = alpine.read_pins(args.pins)
    branch = pins["ALPINE_BRANCH"]
    alpine.ensure_cache(args.cache)
    alpine.remove_stale(args.out + ".new")
    minirootfs = alpine.fetch_verified(
        args.cache,
        branch,
        None,
        pins["MINIROOTFS"],
        lambda data: verify_minirootfs(data, pins["MINIROOTFS_SHA256"]),
    )
    main_index = alpine.load_index(args.cache, branch, "main")
    community_index = alpine.load_index(args.cache, branch, "community")
    closure = resolve_closure(request_list(args.pkg), main_index, community_index)
    overlays = []
    if args.store is not None:
        overlays.append((args.store, STORE_GUEST_PATH))
    overlays.extend((source, dest) for source, dest in args.extra)
    tree = assemble(args.cache, minirootfs_tar(minirootfs), apk_streams(args.cache, branch, closure), overlays)
    create_image(tree, args.out, args.size_gb)


def _one_line(text: str) -> str:
    """`text` with every character outside printable ASCII shown as an escape."""
    return "".join(c if " " <= c <= "~" else ascii(c)[1:-1] for c in text)


def main(argv: list[str]) -> int:
    args = parse_options(argv)  # exits 2 (bad option) or 0 (--help) by itself
    try:
        run(args)
    except (
        alpine.PinsError,
        alpine.VerificationError,
        alpine.ExtractionError,
        ResolutionError,
        AssemblyError,
        OSError,
        subprocess.CalledProcessError,
    ) as exc:
        print(f"{PROG}: {_one_line(str(exc))}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
