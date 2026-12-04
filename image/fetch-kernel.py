"""fetch-kernel.py - unpack the Alpine linux-virt kernel package into the cache.

Reads  the PINS file (image/pins/PINS) and the verified `main` index.
Writes Cache_Dir/kroot/ (kernel config, modules and VERSION) and Cache_Dir/Image
(the raw arm64 kernel image that Virtualization.framework boots).

The kernel and its modules come from one verified package, so the vermagic of
the modules matches the kernel. Nothing is extracted from a file that did not
pass verification. Every member is written through alpine.extract_member().
Host only. Reads and writes only below Cache_Dir.

Usage: fetch-kernel.py [--cache DIR] [--pins FILE] | --help
Exit status: 0 success, 1 failure, 2 usage error.
"""

import argparse
import os
import struct
import sys
import zlib

import alpine

PROG = "fetch-kernel.py"

# The Module_Set: the twelve kernel modules the guest init loads (requirement 13).
MODULE_SET = (
    "netfs",
    "9pnet",
    "9pnet_fd",
    "9p",
    "vsock",
    "vmw_vsock_virtio_transport_common",
    "vmw_vsock_virtio_transport",
    "crc16",
    "mbcache",
    "jbd2",
    "ext4",
    "virtio_blk",
)

KERNEL_PACKAGE = "linux-virt"
KERNEL_REPOSITORY = "main"

# EFI zboot header layout (requirement 12).
ZBOOT_HEADER_SIZE = 64
ZBOOT_TYPE_OFFSET = 24
ZBOOT_TYPE_MAX = 32
ARM64_MAGIC_OFFSET = 56
ARM64_MAGIC = b"ARM\x64"


class ModuleSetError(Exception):
    """The kernel package or the extracted kernel tree does not hold what the guest needs."""


class ZbootError(Exception):
    """The kernel file is not an EFI zboot image that this script can unwrap."""


# ---------------------------------------------------------------------------
# EFI zboot unwrap (requirement 12)
# ---------------------------------------------------------------------------


def unwrap_zboot(data: bytes) -> bytes:
    """Return the raw arm64 Image that the EFI zboot file `data` wraps.

    The file must begin with `MZ`, hold `zimg` at offset 4 and be at least 64
    bytes long. The payload offset (offset 8) and size (offset 12) are
    little-endian unsigned 32-bit values, and the compression type is the
    NUL-terminated text at offset 24 (at most 32 bytes); it must be exactly
    `gzip`. The payload must lie inside the file after the header. It is
    inflated as one complete gzip stream with no unused byte, up to
    alpine.DECOMPRESS_CAP, and the result must be at least 64 bytes with
    `ARM\\x64` at offsets 56 to 59. Bytes after the payload are ignored.

    Raises ZbootError, with the reason in its text, for anything else.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"data must be bytes-like, not {type(data).__name__}")
    data = bytes(data)
    if len(data) < ZBOOT_HEADER_SIZE or data[0:2] != b"MZ" or data[4:8] != b"zimg":
        raise ZbootError(
            "the kernel file is not an EFI zboot image "
            f"(it needs the MZ and zimg marks and at least {ZBOOT_HEADER_SIZE} bytes)"
        )
    offset, size = struct.unpack_from("<II", data, 8)
    raw_type = data[ZBOOT_TYPE_OFFSET : ZBOOT_TYPE_OFFSET + ZBOOT_TYPE_MAX]
    compression = raw_type.split(b"\x00", 1)[0]
    if compression != b"gzip":
        raise ZbootError(
            f"the EFI zboot image uses the compression type {ascii(compression)}; "
            "only gzip is supported"
        )
    if size == 0:
        raise ZbootError("the EFI zboot payload size is 0")
    if offset < ZBOOT_HEADER_SIZE:
        raise ZbootError(
            f"the EFI zboot payload offset {offset} lies inside the {ZBOOT_HEADER_SIZE} byte header"
        )
    if offset + size > len(data):
        raise ZbootError(
            f"the EFI zboot payload (offset {offset}, size {size}) lies beyond the end "
            f"of the {len(data)} byte file"
        )

    inflater = zlib.decompressobj(wbits=zlib.MAX_WBITS | 16)  # gzip framing only
    try:
        image = inflater.decompress(data[offset : offset + size], alpine.DECOMPRESS_CAP + 1)
    except zlib.error as exc:
        raise ZbootError(f"the EFI zboot payload is not a valid gzip stream ({exc})") from None
    if len(image) > alpine.DECOMPRESS_CAP:
        raise ZbootError(
            f"the EFI zboot payload inflates to more than {alpine.DECOMPRESS_CAP} bytes"
        )
    if not inflater.eof:
        raise ZbootError("the EFI zboot payload is an incomplete gzip stream")
    if inflater.unused_data:
        raise ZbootError("the EFI zboot payload has bytes after its gzip stream")
    if (
        len(image) < ZBOOT_HEADER_SIZE
        or image[ARM64_MAGIC_OFFSET : ARM64_MAGIC_OFFSET + 4] != ARM64_MAGIC
    ):
        raise ZbootError(
            "the unwrapped kernel is not an arm64 Image "
            f"(it needs at least {ZBOOT_HEADER_SIZE} bytes and the ARM\\x64 mark at offset "
            f"{ARM64_MAGIC_OFFSET})"
        )
    return image


# ---------------------------------------------------------------------------
# Member selection and the module check (requirement 11)
# ---------------------------------------------------------------------------


def normalized_name(name: str) -> str:
    """The member name with every leading `./` and any trailing `/` removed."""
    while name.startswith("./"):
        name = name[2:]
    return name.rstrip("/")


def wanted_member(name: str) -> bool:
    """True for `boot/vmlinuz*`, `boot/config*` and anything at or below `lib/modules`.

    Every other member (System.map, dtbs-virt, usr, ...) is skipped.
    """
    parts = normalized_name(name).split("/")
    if len(parts) == 2 and parts[0] == "boot":
        return parts[1].startswith(("vmlinuz", "config"))
    return len(parts) >= 2 and parts[0] == "lib" and parts[1] == "modules"


def _entries(path: str) -> list[os.DirEntry]:
    with os.scandir(path) as listing:
        return sorted(listing, key=lambda entry: entry.name)


def _is_real_dir(entry: os.DirEntry) -> bool:
    return entry.is_dir(follow_symlinks=False)


def virt_directory(staging: str) -> str:
    """Return the one directory `lib/modules/*-virt` below `staging`, or raise ModuleSetError.

    Any entry named `*-virt` counts, so a second one of any type is refused, and
    the one entry must be a real directory (a symlink is never followed).
    """
    modules_dir = os.path.join(staging, "lib", "modules")
    try:
        found = [entry for entry in _entries(modules_dir) if entry.name.endswith("-virt")]
    except (FileNotFoundError, NotADirectoryError):
        found = []
    if len(found) != 1:
        raise ModuleSetError(
            f"expected exactly one directory lib/modules/*-virt, found {len(found)}"
        )
    if not _is_real_dir(found[0]):
        raise ModuleSetError("lib/modules/*-virt is not a directory")
    return found[0].path


def _module_files(directory: str, file_name: str) -> list[os.DirEntry]:
    """Every entry named `file_name` at or below `directory`; no symlink is followed."""
    found = []
    for entry in _entries(directory):
        if entry.name == file_name:
            found.append(entry)
        if _is_real_dir(entry):
            found.extend(_module_files(entry.path, file_name))
    return found


def check_module_set(staging: str) -> str:
    """Check the Module_Set below `staging` and return the `*-virt` directory.

    Exactly one `lib/modules/*-virt` directory must exist, and each module must
    exist exactly once below it as a regular file `<module>.ko.gz`. Raises
    ModuleSetError that names the module or the directory count.
    """
    virt = virt_directory(staging)
    for module in MODULE_SET:
        file_name = module + ".ko.gz"
        found = _module_files(virt, file_name)
        if not found:
            raise ModuleSetError(f"module {module} is missing: no {file_name} below the *-virt directory")
        if len(found) > 1:
            raise ModuleSetError(
                f"module {module} appears {len(found)} times: more than one {file_name} "
                "below the *-virt directory"
            )
        if not found[0].is_file(follow_symlinks=False):
            raise ModuleSetError(f"module {module}: {file_name} is not a regular file")
    return virt


def kernel_file(staging: str) -> str:
    """Return the path of the one regular file `boot/vmlinuz*` below `staging`."""
    try:
        found = [
            entry
            for entry in _entries(os.path.join(staging, "boot"))
            if entry.name.startswith("vmlinuz")
        ]
    except (FileNotFoundError, NotADirectoryError):
        found = []
    if len(found) != 1:
        raise ModuleSetError(f"expected exactly one file boot/vmlinuz*, found {len(found)}")
    if not found[0].is_file(follow_symlinks=False):
        raise ModuleSetError(f"boot/{found[0].name} is not a regular file")
    return found[0].path


# ---------------------------------------------------------------------------
# Fetch, extract and swap (requirement 11)
# ---------------------------------------------------------------------------


def _write_new_file(path: str, data: bytes, mode: int) -> None:
    """Create `path` exclusively, never through a symlink, with exactly `mode`."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while len(view):
            view = view[os.write(fd, view) :]
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def select_record(records: list, name: str = KERNEL_PACKAGE) -> alpine.IndexRecord:
    """The one aarch64 record whose package is `name`; ModuleSetError if none or several."""
    chosen = [record for record in records if record.P == name and record.A == alpine.ARCH]
    if len(chosen) != 1:
        raise ModuleSetError(
            f"expected exactly one {name} record for {alpine.ARCH} in the {KERNEL_REPOSITORY} "
            f"index, found {len(chosen)}"
        )
    return chosen[0]


_MODULE_FILES = frozenset(m + ".ko.gz" for m in MODULE_SET)


def _is_unused_module(member: alpine.Member) -> bool:
    """True for a regular `.ko.gz` kernel module outside MODULE_SET.

    Linux's netfilter tree contains case-colliding pairs (e.g. xt_DSCP.ko.gz
    and xt_dscp.ko.gz) that cannot coexist on case-insensitive macOS volumes.
    """
    if member.kind != "file":
        return False
    parts = normalized_name(member.name).split("/")
    if not parts or ".." in parts or "" in parts:
        return False
    base = parts[-1]
    return base.endswith(".ko.gz") and base not in _MODULE_FILES


def extract_wanted(root: str, tar_bytes: bytes) -> None:
    """Extract the wanted members of the tar `tar_bytes` below `root`; every one goes through extract_member."""
    for member in alpine.members_from_tar(tar_bytes):
        if wanted_member(member.name) and not _is_unused_module(member):
            alpine.extract_member(root, member)


def build_staging(
    staging: str, image_new: str, record: alpine.IndexRecord, verified: alpine.VerifiedApk
) -> None:
    """Extract the wanted members into `staging`, check them and write `image_new`.

    `staging` is a new directory. The last file written into it is VERSION.
    """
    extract_wanted(staging, verified.data_stream_tar)
    alpine.apply_directory_modes(staging)
    check_module_set(staging)
    with open(kernel_file(staging), "rb") as handle:
        wrapped = handle.read()
    image = unwrap_zboot(wrapped)
    _write_new_file(image_new, image, 0o644)
    _write_new_file(os.path.join(staging, "VERSION"), (record.V + "\n").encode("ascii"), 0o644)


def swap_in(cache: str) -> None:
    """kroot -> kroot.old, kroot.new -> kroot, Image.new -> Image, remove kroot.old."""
    kroot = os.path.join(cache, "kroot")
    old = kroot + ".old"
    if os.path.lexists(kroot):
        os.rename(kroot, old)
    os.rename(kroot + ".new", kroot)
    os.replace(os.path.join(cache, "Image.new"), os.path.join(cache, "Image"))
    alpine.remove_tree(old)


def run(cache: str, pins_path: str) -> None:
    """The whole fetch: raises on any failure and leaves kroot/ and Image unchanged."""
    branch = alpine.read_pins(pins_path)["ALPINE_BRANCH"]
    alpine.ensure_cache(cache)
    staging = os.path.join(cache, "kroot.new")
    image_new = os.path.join(cache, "Image.new")
    for leftover in (staging, os.path.join(cache, "kroot.old"), image_new):
        alpine.remove_stale(leftover)
    try:
        records = alpine.load_index(cache, branch, KERNEL_REPOSITORY)
        record = select_record(records)
        apk_name = f"{record.P}-{record.V}.apk"
        verified = alpine.fetch_verified(
            cache,
            branch,
            KERNEL_REPOSITORY,
            apk_name,
            lambda data: alpine.verify_apk(data, record),
        )
        os.mkdir(staging)
        os.chmod(staging, 0o755)  # exact, whatever the umask
        build_staging(staging, image_new, record, verified)
        swap_in(cache)
    except BaseException:
        alpine.remove_tree(staging)
        alpine.remove_tree(image_new)
        raise


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _path_argument(text: str) -> str:
    if not text or "\x00" in text:
        raise argparse.ArgumentTypeError("the path must not be empty")
    return text


def build_parser() -> argparse.ArgumentParser:
    here = os.path.dirname(os.path.realpath(__file__))
    parser = argparse.ArgumentParser(
        prog=PROG,
        allow_abbrev=False,
        description=(
            "Unpack the linux-virt kernel package into Cache_Dir/kroot and "
            "write the raw arm64 kernel to Cache_Dir/Image."
        ),
    )
    parser.add_argument(
        "--cache",
        metavar="DIR",
        type=_path_argument,
        default=alpine.default_cache_dir(__file__),
        help="cache directory (default: the cache directory beside this script)",
    )
    parser.add_argument(
        "--pins",
        metavar="FILE",
        type=_path_argument,
        default=os.path.join(here, "pins", "PINS"),
        help="PINS file (default: pins/PINS beside this script)",
    )
    return parser


def _one_line(text: str) -> str:
    """`text` with every character outside printable ASCII shown as an escape."""
    return "".join(c if " " <= c <= "~" else ascii(c)[1:-1] for c in text)


def main(argv: list[str]) -> int:
    args = build_parser().parse_args(argv)  # exits 2 (bad option) or 0 (--help) by itself
    try:
        run(args.cache, args.pins)
    except (
        alpine.PinsError,
        alpine.VerificationError,
        alpine.ExtractionError,
        ModuleSetError,
        ZbootError,
        OSError,
    ) as exc:
        print(f"{PROG}: {_one_line(str(exc))}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
