#!/bin/sh
# build-initramfs.sh - pack the guest /init and twelve kernel modules into an initramfs.
#
# Reads  Cache_Dir/init and Cache_Dir/kroot/ (see fetch-kernel.py).
# Writes Cache_Dir/initramfs.gz.
#
# Host only. No network access. Reads and writes only below Cache_Dir.
# Every program is run by absolute path and PATH is fixed to the system directories.
#
# Usage: build-initramfs.sh [--cache DIR] | --help
# Exit status: 0 success, 1 failure, 2 usage error.

set -eu

PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
LC_ALL=C
export LC_ALL
unset CDPATH
unset IFS
umask 022
# A write past a file size limit then fails with an error message instead of killing the tool.
trap '' XFSZ

PROG=build-initramfs.sh

# The Module_Set: the only modules this script names. Load order is not decided here.
MODULES="netfs 9pnet 9pnet_fd 9p vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport crc16 mbcache jbd2 ext4 virtio_blk"

NL='
'

usage() {
    printf '%s\n' \
        "usage: $PROG [--cache DIR]" \
        "       $PROG --help" \
        "" \
        "Pack Cache_Dir/init and twelve kernel modules from Cache_Dir/kroot into" \
        "Cache_Dir/initramfs.gz." \
        "" \
        "  --cache DIR   cache directory (default: the cache directory beside this script)" \
        "  --help        print this text and exit"
}

usage_error() {
    printf '%s: %s\n' "$PROG" "$1" >&2
    exit 2
}

die() {
    printf '%s: %s\n' "$PROG" "$1" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# Options. Nothing is read or written before they are accepted.
# ---------------------------------------------------------------------------

CACHE_DIR=
while [ $# -gt 0 ]; do
    case $1 in
        --cache)
            if [ $# -lt 2 ] || [ -z "$2" ]; then
                usage_error "--cache needs a directory"
            fi
            CACHE_DIR=$2
            shift 2
            ;;
        --help)
            usage
            exit 0
            ;;
        *)
            usage_error "unknown argument: $1"
            ;;
    esac
done

if [ -z "$CACHE_DIR" ]; then
    # Default: "cache" beside this script, taken from the script path, never from the
    # current directory or from PATH.
    case $0 in
        */*) SCRIPT_DIR=${0%/*} ;;
        *) SCRIPT_DIR=. ;;
    esac
    if [ -z "$SCRIPT_DIR" ]; then
        SCRIPT_DIR=/
    fi
    SCRIPT_DIR=$(cd "$SCRIPT_DIR" && pwd) || die "cannot resolve the directory of $0"
    CACHE_DIR=$SCRIPT_DIR/cache
fi

# A leading "-" must not be read as an option by cd.
case $CACHE_DIR in
    -*) CACHE_DIR=./$CACHE_DIR ;;
esac

# ---------------------------------------------------------------------------
# Validation. Any refusal here ends with status 1 and has written nothing.
# ---------------------------------------------------------------------------

if [ ! -d "$CACHE_DIR" ]; then
    die "cache directory not found: $CACHE_DIR"
fi
CACHE_DIR=$(cd "$CACHE_DIR" && pwd) || die "cannot enter the cache directory"

INIT=$CACHE_DIR/init
KROOT=$CACHE_DIR/kroot
OUT=$CACHE_DIR/initramfs.gz

# Init_Binary: a regular, non-empty file. A symlink could copy a host file into the archive.
if [ -L "$INIT" ]; then
    die "$INIT is a symlink"
elif [ ! -e "$INIT" ]; then
    die "$INIT is absent"
elif [ ! -f "$INIT" ]; then
    die "$INIT is not a regular file"
elif [ ! -s "$INIT" ]; then
    die "$INIT is empty"
fi

# Kernel_Root: a real directory with a VERSION file.
if [ -L "$KROOT" ]; then
    die "$KROOT is a symlink"
elif [ ! -d "$KROOT" ]; then
    die "$KROOT is absent or not a directory"
fi
if [ -L "$KROOT/VERSION" ] || [ ! -f "$KROOT/VERSION" ]; then
    die "$KROOT/VERSION is absent or not a regular file"
fi

# Exactly one real lib/modules/*-virt directory. Symlinked ancestors are refused so that
# nothing below is read from outside Cache_Dir.
for p in "$KROOT/lib" "$KROOT/lib/modules"; do
    if [ -L "$p" ]; then
        die "$p is a symlink"
    fi
done
VIRT_COUNT=0
VIRT_DIR=
for d in "$KROOT/lib/modules"/*-virt; do
    if [ -d "$d" ] && [ ! -L "$d" ]; then
        VIRT_COUNT=$((VIRT_COUNT + 1))
        VIRT_DIR=$d
    fi
done
if [ "$VIRT_COUNT" -ne 1 ]; then
    die "expected exactly one directory $KROOT/lib/modules/*-virt, found $VIRT_COUNT"
fi

# Each module of the Module_Set exists exactly once below that directory, as a regular file.
# Sets MODFILE to its path.
locate_module() {
    lm_name=$1.ko.gz
    lm_found=$(/usr/bin/find "$VIRT_DIR" -name "$lm_name" -print 2>/dev/null) ||
        die "module $1: cannot search $VIRT_DIR"
    if [ -z "$lm_found" ]; then
        die "module $1: no $lm_name below $VIRT_DIR"
    fi
    case $lm_found in
        *"$NL"*) die "module $1: more than one $lm_name below $VIRT_DIR" ;;
    esac
    if [ -L "$lm_found" ]; then
        die "module $1: $lm_name is a symlink"
    elif [ ! -f "$lm_found" ]; then
        die "module $1: $lm_name is not a regular file"
    fi
    MODFILE=$lm_found
}

# Collect the twelve module file paths in the positional parameters, in Module_Set order.
set --
for m in $MODULES; do
    locate_module "$m"
    set -- "$@" "$MODFILE"
done

# The output name must not be a directory: mv would move the new file into it.
if [ -d "$OUT" ]; then
    die "$OUT is a directory"
fi

# ---------------------------------------------------------------------------
# Build. From here on, every exit removes the temporary files.
# ---------------------------------------------------------------------------

WORK=
OUT_NEW=
ERRF=

cleanup() {
    cl_status=$?
    if [ -n "$WORK" ]; then
        /bin/rm -rf "$WORK" 2>/dev/null || :
    fi
    if [ -n "$OUT_NEW" ]; then
        /bin/rm -rf "$OUT_NEW" 2>/dev/null || :
    fi
    exit "$cl_status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Report a failed tool: our own line, with the first line of the tool's message if any.
fail_tool() {
    ft_detail=
    if [ -n "$ERRF" ] && [ -r "$ERRF" ]; then
        IFS= read -r ft_detail < "$ERRF" || :
    fi
    if [ -n "$ft_detail" ]; then
        die "$1: $ft_detail"
    fi
    die "$1"
}

# Cache_Dir/dl/ exists after every accepted run of a cache-using script.
if [ ! -d "$CACHE_DIR/dl" ]; then
    /bin/mkdir "$CACHE_DIR/dl" 2>/dev/null || die "cannot create $CACHE_DIR/dl"
fi

# Initramfs_Staging area: a fresh directory with mode 0700 (mktemp), below Cache_Dir.
# It holds the tree to pack in root/ and the intermediate files beside it, so that the
# tree holds exactly what the archive must hold.
WORK=$(/usr/bin/mktemp -d "$CACHE_DIR/initramfs.XXXXXX" 2>/dev/null) ||
    die "cannot create a temporary directory below $CACHE_DIR"
ERRF=$WORK/err
STAGE=$WORK/root
RAW=$WORK/names.raw
NAMES=$WORK/names
CPIO=$WORK/initramfs.cpio

/bin/mkdir "$STAGE" "$STAGE/modules" "$STAGE/proc" "$STAGE/sys" "$STAGE/dev" "$STAGE/workspace" \
    2>"$ERRF" || fail_tool "cannot create the staging tree"
/bin/chmod 0755 "$STAGE" "$STAGE/modules" "$STAGE/proc" "$STAGE/sys" "$STAGE/dev" "$STAGE/workspace" \
    2>"$ERRF" || fail_tool "cannot set modes on the staging tree"

/bin/cp "$INIT" "$STAGE/init" 2>"$ERRF" || fail_tool "cannot copy $INIT"
/bin/chmod 0755 "$STAGE/init" 2>"$ERRF" || fail_tool "cannot set the mode of init"

for m in $MODULES; do
    /bin/cp "$1" "$STAGE/modules/$m.ko.gz" 2>"$ERRF" || fail_tool "module $m: cannot copy $1"
    /bin/chmod 0644 "$STAGE/modules/$m.ko.gz" 2>"$ERRF" || fail_tool "module $m: cannot set the mode"
    shift
done

# Member names in ascending byte order (LC_ALL=C). The root entry "." is left out.
rc=0
( cd "$STAGE" && /usr/bin/find . ! -name . -print > "$RAW" ) 2>"$ERRF" || rc=$?
if [ "$rc" -ne 0 ]; then
    fail_tool "cannot list the staging tree (status $rc)"
fi
rc=0
/usr/bin/sort "$RAW" > "$NAMES" 2>"$ERRF" || rc=$?
if [ "$rc" -ne 0 ]; then
    fail_tool "cannot sort the member names (status $rc)"
fi

# cpio writes an intermediate file and its status is checked before gzip runs.
# The two programs are never joined by a pipe, so a cpio failure cannot be missed.
rc=0
( cd "$STAGE" && /usr/bin/cpio -o -H newc < "$NAMES" > "$CPIO" ) 2>"$ERRF" || rc=$?
if [ "$rc" -ne 0 ]; then
    fail_tool "cpio failed (status $rc)"
fi

OUT_NEW=$OUT.new
/bin/rm -rf "$OUT_NEW" 2>"$ERRF" || fail_tool "cannot remove the stale $OUT_NEW"
rc=0
{ /usr/bin/gzip -9 -c < "$CPIO" > "$OUT_NEW"; } 2>"$ERRF" || rc=$?
if [ "$rc" -ne 0 ]; then
    fail_tool "gzip failed (status $rc)"
fi
/bin/chmod 0644 "$OUT_NEW" 2>"$ERRF" || fail_tool "cannot set the mode of $OUT_NEW"

/bin/mv -f "$OUT_NEW" "$OUT" 2>"$ERRF" || fail_tool "cannot rename $OUT_NEW to $OUT"
OUT_NEW=
exit 0
