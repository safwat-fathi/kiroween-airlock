#!/bin/sh
# fetch-pnpm.sh: fetch the pinned pnpm release for the guest image and unpack it into the cache.
#
# Usage: sh image/fetch-pnpm.sh [--cache DIR] [--pins FILE] [--help]
#
# Reads PNPM_VERSION and PNPM_SHA256 from the PINS file (default: pins/PINS beside this script).
# Downloads pnpm-linux-arm64-musl.tar.gz of that release into <cache>/dl/, checks its SHA-256 on
# every run, unpacks it into <cache>/pnpm.new/ and swaps that into <cache>/pnpm/. Nothing from
# the tarball is ever run on the host.
#
# Exit status: 0 success, 1 failure, 2 usage error.

set -eu

PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
# Byte-wise character ranges in the patterns below.
LC_ALL=C
export LC_ALL
unset CDPATH

PROG=fetch-pnpm.sh

CACHE_DIR=
PINS_FILE=

# Paths and names that the exit handler needs. Set once the options have been accepted.
DL_DIR=
DL_PART=
GOMOD_TMP=
PNPM_DIR=
PNPM_NEW=
PNPM_OLD=
SWAPPING=0

# Pin values, filled in by read_pins.
PIN_BRANCH=
PIN_MINIROOTFS=
PIN_MINIROOTFS_SHA256=
PIN_PNPM_VERSION=
PIN_PNPM_SHA256=

usage() {
    printf '%s\n' \
        "Usage: $PROG [--cache DIR] [--pins FILE] [--help]" \
        "" \
        "Fetch the pinned pnpm release, check its SHA-256 and unpack it into DIR/pnpm/." \
        "" \
        "  --cache DIR   cache directory (default: the cache directory beside this script's directory)" \
        "  --pins FILE   pinned inputs (default: pins/PINS beside this script)" \
        "  --help        print this text and exit"
}

fail() {
    printf '%s: %s\n' "$PROG" "$*" >&2
    exit 1
}

usage_error() {
    printf '%s: %s\n' "$PROG" "$*" >&2
    printf '%s: try --help\n' "$PROG" >&2
    exit 2
}

# ---------------------------------------------------------------------------
# Options. Nothing is created and no network access happens before they pass.
# ---------------------------------------------------------------------------

while [ $# -gt 0 ]; do
    case $1 in
        --help)
            usage
            exit 0
            ;;
        --cache)
            [ $# -ge 2 ] || usage_error "option --cache needs a value"
            case $2 in
                '' | -*) usage_error "option --cache needs a directory, got: $2" ;;
            esac
            CACHE_DIR=$2
            shift 2
            ;;
        --pins)
            [ $# -ge 2 ] || usage_error "option --pins needs a value"
            case $2 in
                '' | -*) usage_error "option --pins needs a file, got: $2" ;;
            esac
            PINS_FILE=$2
            shift 2
            ;;
        *)
            usage_error "unknown argument: $1"
            ;;
    esac
done

# The default locations come from this script's own path, never from the current directory or PATH.
case $0 in
    */*) script_dir=${0%/*} ;;
    *) script_dir=. ;;
esac
[ -n "$script_dir" ] || script_dir=/
SCRIPT_DIR=$(cd "$script_dir" && pwd -P) || fail "cannot resolve the directory of $0"
[ -n "$CACHE_DIR" ] || CACHE_DIR=$SCRIPT_DIR/cache
[ -n "$PINS_FILE" ] || PINS_FILE=$SCRIPT_DIR/pins/PINS

DL_DIR=$CACHE_DIR/dl
PNPM_DIR=$CACHE_DIR/pnpm
PNPM_NEW=$CACHE_DIR/pnpm.new
PNPM_OLD=$CACHE_DIR/pnpm.old

# ---------------------------------------------------------------------------
# Exit handler: leave no .part, .new or .old behind, on success, failure and signals.
# ---------------------------------------------------------------------------

# Remove a file or tree without following symlinks. Directories that a tarball made read-only are
# made writable first so that rm can empty them.
remove_tree() {
    if [ -d "$1" ] && [ ! -L "$1" ]; then
        /bin/chmod -R u+rwx "$1" 2>/dev/null || :
    fi
    /bin/rm -rf "$1"
}

cleanup() {
    trap - EXIT INT TERM HUP
    # Interrupted between the two renames of the swap: put the previous tree back.
    if [ "$SWAPPING" -eq 1 ] && [ ! -e "$PNPM_DIR" ] && [ ! -L "$PNPM_DIR" ] && [ -d "$PNPM_OLD" ]; then
        /bin/mv "$PNPM_OLD" "$PNPM_DIR" 2>/dev/null || :
    fi
    remove_tree "$PNPM_NEW" 2>/dev/null || :
    if [ -n "$DL_PART" ]; then
        remove_tree "$DL_PART" 2>/dev/null || :
    fi
    if [ -n "$GOMOD_TMP" ]; then
        /bin/rm -f "$GOMOD_TMP" 2>/dev/null || :
    fi
    # Keep the old tree only if it is the sole copy left.
    if [ -e "$PNPM_DIR" ] || [ -L "$PNPM_DIR" ]; then
        remove_tree "$PNPM_OLD" 2>/dev/null || :
    fi
}

trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# ---------------------------------------------------------------------------
# Cache directory, go.mod placeholder, stale paths.
# ---------------------------------------------------------------------------

/bin/mkdir -p "$CACHE_DIR" "$DL_DIR" || fail "cannot create $CACHE_DIR/dl"

# Cache_Dir/go.mod must hold exactly "module cache" and one newline, so that go skips the tree.
ensure_go_mod() {
    gm_path=$CACHE_DIR/go.mod
    if [ -d "$gm_path" ] && [ ! -L "$gm_path" ]; then
        fail "$gm_path is a directory"
    fi
    if [ -f "$gm_path" ] && [ ! -L "$gm_path" ]; then
        gm_ok=0
        gm_first=
        gm_second=
        {
            if IFS= read -r gm_first && [ "$gm_first" = "module cache" ]; then
                if IFS= read -r gm_second; then
                    :
                elif [ -z "$gm_second" ]; then
                    gm_ok=1
                fi
            fi
        } < "$gm_path"
        if [ "$gm_ok" -eq 1 ]; then
            return 0
        fi
    fi
    GOMOD_TMP=$gm_path.$$.new
    printf 'module cache\n' > "$GOMOD_TMP" || fail "cannot write $GOMOD_TMP"
    # mv would move the new file into the directory that a symlink named go.mod points to, so the
    # link itself is removed first (rm does not follow it).
    if [ -L "$gm_path" ]; then
        /bin/rm -f "$gm_path" || fail "cannot remove the symlink $gm_path"
    fi
    /bin/mv -f "$GOMOD_TMP" "$gm_path" || fail "cannot replace $gm_path"
    GOMOD_TMP=
}
ensure_go_mod

# A stale tree or partial download from an interrupted run.
for stale in "$PNPM_NEW" "$PNPM_OLD"; do
    if [ -e "$stale" ] || [ -L "$stale" ]; then
        remove_tree "$stale" || fail "cannot remove $stale"
    fi
done
for stale in "$DL_DIR"/pnpm-v*-linux-arm64-musl.tar.gz.part; do
    if [ -e "$stale" ] || [ -L "$stale" ]; then
        remove_tree "$stale" || fail "cannot remove $stale"
    fi
done

# ---------------------------------------------------------------------------
# PINS: the grammar of requirement 3 criteria 1 to 3, 5 and 6, parsed without quoting or sourcing.
# ---------------------------------------------------------------------------

pins_fail() {
    if [ -n "$1" ]; then
        fail "$PINS_FILE: line $1: $2"
    fi
    fail "$PINS_FILE: $2"
}

is_digits() {
    case $1 in
        '' | *[!0-9]*) return 1 ;;
    esac
    return 0
}

# Three dot-separated groups of digits.
is_triple() {
    case $1 in
        *.*.*) ;;
        *) return 1 ;;
    esac
    t_first=${1%%.*}
    t_rest=${1#*.}
    t_second=${t_rest%%.*}
    t_third=${t_rest#*.}
    if is_digits "$t_first" && is_digits "$t_second" && is_digits "$t_third"; then
        return 0
    fi
    return 1
}

pin_chars_ok() {
    case $1 in
        '' | *[!A-Za-z0-9._-]*) return 1 ;;
    esac
    return 0
}

# 64 lowercase hexadecimal digits.
pin_hex64_ok() {
    pin_chars_ok "$1" || return 1
    [ "${#1}" -eq 64 ] || return 1
    case $1 in
        *[!0-9a-f]*) return 1 ;;
    esac
    return 0
}

# v<digits>.<digits>
pin_branch_ok() {
    pin_chars_ok "$1" || return 1
    case $1 in
        v*.*) ;;
        *) return 1 ;;
    esac
    pb_rest=${1#v}
    pb_major=${pb_rest%%.*}
    pb_minor=${pb_rest#*.}
    if is_digits "$pb_major" && is_digits "$pb_minor"; then
        return 0
    fi
    return 1
}

# alpine-minirootfs-<major>.<minor>.<patch>-aarch64.tar.gz
pin_minirootfs_ok() {
    pin_chars_ok "$1" || return 1
    case $1 in
        alpine-minirootfs-*-aarch64.tar.gz) ;;
        *) return 1 ;;
    esac
    pm_mid=${1#alpine-minirootfs-}
    pm_mid=${pm_mid%-aarch64.tar.gz}
    is_triple "$pm_mid"
}

# <digits>.<digits>.<digits>
pin_version_ok() {
    pin_chars_ok "$1" || return 1
    is_triple "$1"
}

# At most 4096 bytes, valid UTF-8 (RFC 3629), no NUL, no CR, and the last line ends with a newline.
# od prints the bytes as decimal numbers, which a state machine then checks one by one.
check_pins_bytes() {
    pc_data=$(/usr/bin/od -An -v -tu1 -N 4097 < "$PINS_FILE") || pins_fail "" "cannot read the file"
    pc_count=0
    pc_last=0
    pc_need=0
    pc_lo=128
    pc_hi=191
    for pc_byte in $pc_data; do
        pc_count=$((pc_count + 1))
        if [ "$pc_count" -gt 4096 ]; then
            pins_fail "" "file is larger than 4096 bytes"
        fi
        pc_last=$pc_byte
        if [ "$pc_need" -gt 0 ]; then
            if [ "$pc_byte" -lt "$pc_lo" ] || [ "$pc_byte" -gt "$pc_hi" ]; then
                pins_fail "" "file is not valid UTF-8 (byte $pc_count)"
            fi
            pc_need=$((pc_need - 1))
            pc_lo=128
            pc_hi=191
            continue
        fi
        if [ "$pc_byte" -eq 0 ] || [ "$pc_byte" -eq 13 ]; then
            pins_fail "" "file holds a NUL or CR byte (byte $pc_count)"
        elif [ "$pc_byte" -lt 128 ]; then
            :
        elif [ "$pc_byte" -ge 194 ] && [ "$pc_byte" -le 223 ]; then
            pc_need=1
        elif [ "$pc_byte" -eq 224 ]; then
            pc_need=2
            pc_lo=160
        elif [ "$pc_byte" -eq 237 ]; then
            pc_need=2
            pc_hi=159
        elif [ "$pc_byte" -ge 225 ] && [ "$pc_byte" -le 239 ]; then
            pc_need=2
        elif [ "$pc_byte" -eq 240 ]; then
            pc_need=3
            pc_lo=144
        elif [ "$pc_byte" -eq 244 ]; then
            pc_need=3
            pc_hi=143
        elif [ "$pc_byte" -ge 241 ] && [ "$pc_byte" -le 243 ]; then
            pc_need=3
        else
            pins_fail "" "file is not valid UTF-8 (byte $pc_count)"
        fi
    done
    if [ "$pc_need" -ne 0 ]; then
        pins_fail "" "file is not valid UTF-8 (cut off at the end)"
    fi
    if [ "$pc_count" -eq 0 ]; then
        pins_fail "" "file is empty"
    fi
    if [ "$pc_last" -ne 10 ]; then
        pins_fail "" "the last line does not end with a newline"
    fi
}

read_pins() {
    [ -f "$PINS_FILE" ] || pins_fail "" "not a regular file"
    check_pins_bytes

    rp_no=0
    while IFS= read -r rp_line; do
        rp_no=$((rp_no + 1))
        case $rp_line in
            '' | '#'*) continue ;;
            *=*) ;;
            *) pins_fail "$rp_no" "the line is not empty, a comment or KEY=VALUE" ;;
        esac
        rp_key=${rp_line%%=*}
        rp_val=${rp_line#*=}
        case $rp_key in
            ALPINE_BRANCH)
                [ -z "$PIN_BRANCH" ] || pins_fail "$rp_no" "key $rp_key appears twice"
                pin_branch_ok "$rp_val" || pins_fail "$rp_no" "bad value for $rp_key"
                PIN_BRANCH=$rp_val
                ;;
            MINIROOTFS)
                [ -z "$PIN_MINIROOTFS" ] || pins_fail "$rp_no" "key $rp_key appears twice"
                pin_minirootfs_ok "$rp_val" || pins_fail "$rp_no" "bad value for $rp_key"
                PIN_MINIROOTFS=$rp_val
                ;;
            MINIROOTFS_SHA256)
                [ -z "$PIN_MINIROOTFS_SHA256" ] || pins_fail "$rp_no" "key $rp_key appears twice"
                pin_hex64_ok "$rp_val" || pins_fail "$rp_no" "bad value for $rp_key"
                PIN_MINIROOTFS_SHA256=$rp_val
                ;;
            PNPM_VERSION)
                [ -z "$PIN_PNPM_VERSION" ] || pins_fail "$rp_no" "key $rp_key appears twice"
                pin_version_ok "$rp_val" || pins_fail "$rp_no" "bad value for $rp_key"
                PIN_PNPM_VERSION=$rp_val
                ;;
            PNPM_SHA256)
                [ -z "$PIN_PNPM_SHA256" ] || pins_fail "$rp_no" "key $rp_key appears twice"
                pin_hex64_ok "$rp_val" || pins_fail "$rp_no" "bad value for $rp_key"
                PIN_PNPM_SHA256=$rp_val
                ;;
            *)
                pins_fail "$rp_no" "unknown key"
                ;;
        esac
    done < "$PINS_FILE"

    [ -n "$PIN_BRANCH" ] || pins_fail "" "missing key ALPINE_BRANCH"
    [ -n "$PIN_MINIROOTFS" ] || pins_fail "" "missing key MINIROOTFS"
    [ -n "$PIN_MINIROOTFS_SHA256" ] || pins_fail "" "missing key MINIROOTFS_SHA256"
    [ -n "$PIN_PNPM_VERSION" ] || pins_fail "" "missing key PNPM_VERSION"
    [ -n "$PIN_PNPM_SHA256" ] || pins_fail "" "missing key PNPM_SHA256"

    # <major>.<minor> of MINIROOTFS must equal the branch number without its leading v.
    rp_mid=${PIN_MINIROOTFS#alpine-minirootfs-}
    rp_mid=${rp_mid%-aarch64.tar.gz}
    [ "${rp_mid%.*}" = "${PIN_BRANCH#v}" ] || pins_fail "" "MINIROOTFS does not belong to ALPINE_BRANCH"
}

read_pins

# ---------------------------------------------------------------------------
# Download, verify, unpack, swap.
# ---------------------------------------------------------------------------

DL_NAME=pnpm-v${PIN_PNPM_VERSION}-linux-arm64-musl.tar.gz
DL_FILE=$DL_DIR/$DL_NAME
DL_PART=$DL_FILE.part
URL=https://github.com/pnpm/pnpm/releases/download/v${PIN_PNPM_VERSION}/pnpm-linux-arm64-musl.tar.gz

# Print the SHA-256 of file $1 as 64 lowercase hex digits. The shell never sees the file name in
# openssl's output, because the file comes in on standard input.
sha256_of() {
    sh_out=$(/usr/bin/openssl dgst -sha256 < "$1") || return 1
    sh_sum=${sh_out##*= }
    pin_hex64_ok "$sh_sum" || return 1
    printf '%s\n' "$sh_sum"
}

if [ -e "$DL_FILE" ] || [ -L "$DL_FILE" ]; then
    # Already in dl/: hash it again on this run, as for a fresh download.
    if [ ! -f "$DL_FILE" ] || [ -L "$DL_FILE" ]; then
        fail "$DL_FILE is not a regular file"
    fi
    got=$(sha256_of "$DL_FILE") || fail "cannot compute the SHA-256 of $DL_FILE"
    if [ "$got" != "$PIN_PNPM_SHA256" ]; then
        /bin/rm -f "$DL_FILE" || :
        fail "SHA-256 mismatch for $DL_FILE: expected $PIN_PNPM_SHA256, got $got; the file was removed"
    fi
else
    /usr/bin/curl --fail --silent --show-error --location \
        --proto =https --proto-redir =https \
        --connect-timeout 30 --max-time 900 \
        --output "$DL_PART" "$URL" || {
        rc=$?
        fail "curl failed with status $rc for $URL"
    }
    got=$(sha256_of "$DL_PART") || fail "cannot compute the SHA-256 of $DL_NAME"
    if [ "$got" != "$PIN_PNPM_SHA256" ]; then
        /bin/rm -f "$DL_PART" || :
        fail "SHA-256 mismatch for $DL_NAME: expected $PIN_PNPM_SHA256, got $got; the download was removed"
    fi
    /bin/mv "$DL_PART" "$DL_FILE" || fail "cannot rename $DL_PART"
fi

# Unpack. tar runs without -P, so it strips a leading slash and refuses names with .. components and
# paths that go through a symlink. The tree is then checked before anything is trusted.
/bin/mkdir "$PNPM_NEW" || fail "cannot create $PNPM_NEW"
/usr/bin/tar -xzf "$DL_FILE" -C "$PNPM_NEW" || fail "tar could not unpack $DL_FILE"

# Regular files, directories and hard links (which look like regular files) are fine. A symlink,
# device, FIFO or socket is not.
if ! odd=$(/usr/bin/find "$PNPM_NEW" ! -type f ! -type d -print); then
    fail "cannot scan $PNPM_NEW"
fi
if [ -n "$odd" ]; then
    fail "$DL_NAME holds a symlink, device, FIFO or socket"
fi
# -type f does not follow a symlink, so this also requires pnpm to be a regular file. -prune keeps
# find from looking inside a directory named pnpm and reporting an executable file there instead.
if ! exe=$(/usr/bin/find "$PNPM_NEW/pnpm" -prune -type f -perm -0100 -print 2>/dev/null); then
    exe=
fi
if [ -z "$exe" ]; then
    fail "$DL_NAME does not hold pnpm as a regular file with the owner execute bit"
fi

# Swap: pnpm to pnpm.old, pnpm.new to pnpm, then drop pnpm.old.
SWAPPING=1
if [ -e "$PNPM_DIR" ] || [ -L "$PNPM_DIR" ]; then
    /bin/mv "$PNPM_DIR" "$PNPM_OLD" || fail "cannot move $PNPM_DIR aside"
fi
if ! /bin/mv "$PNPM_NEW" "$PNPM_DIR"; then
    fail "cannot move $PNPM_NEW into place"
fi
SWAPPING=0
if [ -e "$PNPM_OLD" ] || [ -L "$PNPM_OLD" ]; then
    remove_tree "$PNPM_OLD" || fail "cannot remove $PNPM_OLD"
fi

exit 0
