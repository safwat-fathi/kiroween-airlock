#!/bin/sh
# bench.sh: time an offline pnpm install of the benchmark fixture inside the airlock guest.
#
# Usage: bench.sh AIRLOCK [--cache DIR]
#        bench.sh --help
#
# AIRLOCK is the absolute path of the airlock binary. The script selects no image on its own: which image
# the binary boots is decided outside this script. Steps, in this order:
#
#   1. check that AIRLOCK is an executable file (before anything is fetched or built);
#   2. copy the three files of testdata/bench/ into Cache_Dir/bench-work/;
#   3. pnpm fetch, there, into Cache_Dir/bench-store/ (the only step that reaches the network);
#   4. build Cache_Dir/bench-rootfs.img with build-rootfs.py --store Cache_Dir/bench-store;
#   5. time, through AIRLOCK, the guest command
#      pnpm install --frozen-lockfile --ignore-scripts --offline --store-dir /opt/pnpm-store
#      run with Cache_Dir/bench-work as the working directory.
#
# Standard output holds one line: "bench: install <seconds>s". Everything else goes to standard error.
# testdata/bench/ is only read; every write is below Cache_Dir.
# Exit status: 0 when the timed install exited 0, 1 on any failure, 2 on a usage error.
set -eu

# Resolve pnpm and python3 through PATH exactly once, before anything else, then run each only by the absolute
# path found here. A missing one is reported after the checks that do not need it.
PNPM=$(command -v pnpm 2>/dev/null) || PNPM=
case "$PNPM" in
    /*) ;;
    */*) PNPM=$(pwd)/$PNPM ;;
    *) PNPM= ;;
esac
if [ -n "$PNPM" ]; then
    if [ ! -f "$PNPM" ] || [ ! -x "$PNPM" ]; then
        PNPM=
    fi
fi
PYTHON3=$(command -v python3 2>/dev/null) || PYTHON3=
case "$PYTHON3" in
    /*) ;;
    */*) PYTHON3=$(pwd)/$PYTHON3 ;;
    *) PYTHON3= ;;
esac
if [ -n "$PYTHON3" ]; then
    if [ ! -f "$PYTHON3" ] || [ ! -x "$PYTHON3" ]; then
        PYTHON3=
    fi
fi

# From here on only the system directories are searched, and every other program is named by absolute path.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset CDPATH

PROG=bench.sh
AIRLOCK=
CACHE_DIR=
TMP_GOMOD=

die() {
    printf '%s: %s\n' "$PROG" "$*" >&2
    exit 1
}

usage_error() {
    printf '%s: %s (try --help)\n' "$PROG" "$*" >&2
    exit 2
}

usage() {
    printf 'Usage: %s AIRLOCK [--cache DIR]\n' "$PROG"
    printf '       %s --help\n' "$PROG"
    printf '\n'
    printf 'Time an offline pnpm install of testdata/bench/ inside the airlock guest.\n'
    printf '\n'
    printf '  AIRLOCK      absolute path of the airlock binary (no image is selected by this script)\n'
    printf '  --cache DIR  generated-files directory (default: the cache directory beside this script)\n'
    printf '  --help       print this text and exit\n'
    printf '\n'
    printf 'Prints one line: bench: install <seconds>s\n'
}

cleanup() {
    if [ -n "$TMP_GOMOD" ]; then
        /bin/rm -f "$TMP_GOMOD" || :
    fi
}

# Options. Any problem here exits 2 before anything is created or changed.
while [ $# -gt 0 ]; do
    case "$1" in
        --cache)
            if [ $# -lt 2 ]; then
                usage_error "--cache needs a directory"
            fi
            case "$2" in
                '' | -*) usage_error "--cache needs a directory, got: $2" ;;
            esac
            CACHE_DIR=$2
            shift 2
            ;;
        --help)
            usage
            exit 0
            ;;
        -*)
            usage_error "unknown argument: $1"
            ;;
        *)
            if [ -n "$AIRLOCK" ]; then
                usage_error "unexpected argument: $1"
            fi
            AIRLOCK=$1
            shift
            ;;
    esac
done

if [ -z "$AIRLOCK" ]; then
    usage_error "the path of the airlock binary is required"
fi
case "$AIRLOCK" in
    /*) ;;
    *) usage_error "the airlock binary must be given as an absolute path, got: $AIRLOCK" ;;
esac

# The binary is checked before anything is fetched, built or created.
if [ ! -f "$AIRLOCK" ]; then
    die "the airlock binary is missing or not a file: $AIRLOCK"
fi
if [ ! -x "$AIRLOCK" ]; then
    die "the airlock binary is not executable: $AIRLOCK"
fi
if [ -z "$PNPM" ]; then
    die "pnpm not found on PATH; install it with: brew install pnpm"
fi
if [ -z "$PYTHON3" ]; then
    die "python3 not found on PATH"
fi

# Locate the fixture and the builder from this script's own path, never from the current directory or from PATH.
case "$0" in
    */*) SCRIPT_DIR=${0%/*} ;;
    *) SCRIPT_DIR=. ;;
esac
if [ -z "$SCRIPT_DIR" ]; then
    SCRIPT_DIR=/
fi
SCRIPT_DIR=$(cd "$SCRIPT_DIR" >/dev/null 2>&1 && pwd -P) || die "cannot locate the directory of this script"
BENCH_DIR=$SCRIPT_DIR/../testdata/bench
for f in package.json pnpm-workspace.yaml pnpm-lock.yaml; do
    if [ ! -f "$BENCH_DIR/$f" ] || [ -L "$BENCH_DIR/$f" ]; then
        die "missing fixture file (a regular file is required): $BENCH_DIR/$f"
    fi
done
if [ ! -f "$SCRIPT_DIR/build-rootfs.py" ]; then
    die "missing $SCRIPT_DIR/build-rootfs.py"
fi

if [ -z "$CACHE_DIR" ]; then
    CACHE_DIR=$SCRIPT_DIR/cache
fi
case "$CACHE_DIR" in
    /*) ;;
    *) CACHE_DIR=$(pwd)/$CACHE_DIR ;;
esac

WORK=$CACHE_DIR/bench-work
STORE=$CACHE_DIR/bench-store
IMAGE=$CACHE_DIR/bench-rootfs.img

trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
trap cleanup EXIT

# Cache_Dir, dl/ and go.mod (exactly "module cache" and one newline) so that go skips the trees below it.
/bin/mkdir -p "$CACHE_DIR/dl" || die "cannot create $CACHE_DIR/dl"
GOMOD=$CACHE_DIR/go.mod
if [ -d "$GOMOD" ]; then
    die "$GOMOD is a directory"
fi
if [ -L "$GOMOD" ] || ! printf 'module cache\n' | /usr/bin/cmp -s - "$GOMOD" 2>/dev/null; then
    TMP_GOMOD=$GOMOD.$$
    printf 'module cache\n' > "$TMP_GOMOD" || die "cannot write $GOMOD"
    /bin/mv -f "$TMP_GOMOD" "$GOMOD" || die "cannot write $GOMOD"
    TMP_GOMOD=
fi

# A fresh work directory holding copies of the three fixture files; the fixture itself is never touched.
/bin/rm -rf "$WORK" || die "cannot remove $WORK"
/bin/mkdir "$WORK" || die "cannot create $WORK"
for f in package.json pnpm-workspace.yaml pnpm-lock.yaml; do
    /bin/cp "$BENCH_DIR/$f" "$WORK/$f" || die "cannot copy $BENCH_DIR/$f"
done
/bin/mkdir -p "$STORE" || die "cannot create $STORE"

# The only step with network access: fill the store from the committed lockfile, without running package scripts.
STATUS=0
( cd "$WORK" && "$PNPM" fetch --ignore-scripts --store-dir "$STORE" ) </dev/null >&2 || STATUS=$?
if [ "$STATUS" -ne 0 ]; then
    die "pnpm fetch failed with status $STATUS"
fi

# The benchmark image: the base image plus the filled store at /opt/pnpm-store.
STATUS=0
"$PYTHON3" -B "$SCRIPT_DIR/build-rootfs.py" --cache "$CACHE_DIR" --store "$STORE" --out "$IMAGE" </dev/null >&2 || STATUS=$?
if [ "$STATUS" -ne 0 ]; then
    die "build-rootfs.py failed with status $STATUS"
fi

# Time the offline install in the guest. Wall-clock seconds come from python3, as the shell has no sub-second clock.
START=$("$PYTHON3" -B -c 'import time; print("%.3f" % time.time())') || die "cannot read the clock"
STATUS=0
( cd "$WORK" && "$AIRLOCK" run pnpm install --frozen-lockfile --ignore-scripts --offline --store-dir /opt/pnpm-store ) </dev/null >&2 || STATUS=$?
END=$("$PYTHON3" -B -c 'import time; print("%.3f" % time.time())') || die "cannot read the clock"
SECONDS_TAKEN=$("$PYTHON3" -B -c 'import sys; print("%.1f" % (float(sys.argv[2]) - float(sys.argv[1])))' "$START" "$END") || die "cannot compute the elapsed time"

printf 'bench: install %ss\n' "$SECONDS_TAKEN"
if [ "$STATUS" -ne 0 ]; then
    printf '%s: the guest install ended with status %s\n' "$PROG" "$STATUS" >&2
    exit 1
fi
exit 0
