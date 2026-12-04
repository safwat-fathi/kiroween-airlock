#!/bin/sh
# stage-opencode.sh: stage the pinned opencode agent on the host.
#
# Copies the three pin files of image/pins/opencode/ into a fresh Cache_Dir/opencode.new/ and installs there with
# pnpm, from the committed lockfile and with package scripts disabled. On success the staged tree replaces
# Cache_Dir/opencode/ (opencode -> opencode.old, opencode.new -> opencode, remove opencode.old). On any failure
# opencode.new is removed and an existing opencode/ stays as it was. Nothing below image/pins/ is ever written.
#
# Self-contained twin of stage-agent.sh (design decision DD-3). Keep the two in step.
set -eu

# Resolve pnpm through PATH exactly once, before anything else, then run it only by the absolute path found here.
# A missing pnpm is reported after option parsing, so that --help and usage errors do not depend on it.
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

# From here on only the system directories are searched, and every other program is named by absolute path.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset CDPATH

PROG=stage-opencode.sh
NAME=opencode
CACHE_DIR=
NEW=
OLD=
DEST=
TMP_GOMOD=
CLEAN_NEW=0

die() {
    printf '%s: %s\n' "$PROG" "$*" >&2
    exit 1
}

usage_error() {
    printf '%s: %s (try --help)\n' "$PROG" "$*" >&2
    exit 2
}

usage() {
    printf 'Usage: %s [--cache DIR] [--help]\n' "$PROG"
    printf '\n'
    printf 'Stage the pinned opencode agent into DIR/%s.\n' "$NAME"
    printf 'The tree is installed with pnpm from image/pins/%s/, using the committed lockfile and without\n' "$NAME"
    printf 'running package scripts. image/pins/ is not modified.\n'
    printf '\n'
    printf '  --cache DIR  generated-files directory (default: the cache directory beside this script)\n'
    printf '  --help       print this text and exit\n'
}

cleanup() {
    if [ -n "$TMP_GOMOD" ]; then
        /bin/rm -f "$TMP_GOMOD" || :
    fi
    if [ "$CLEAN_NEW" = 1 ]; then
        /bin/rm -rf "$NEW" || :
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
        *)
            usage_error "unknown argument: $1"
            ;;
    esac
done

if [ -z "$PNPM" ]; then
    die "pnpm not found on PATH; install it with: brew install pnpm"
fi

# Locate the pins from this script's own path, never from the current directory or from PATH.
case "$0" in
    */*) SCRIPT_DIR=${0%/*} ;;
    *) SCRIPT_DIR=. ;;
esac
if [ -z "$SCRIPT_DIR" ]; then
    SCRIPT_DIR=/
fi
SCRIPT_DIR=$(cd "$SCRIPT_DIR" >/dev/null 2>&1 && pwd -P) || die "cannot locate the directory of this script"

if [ -z "$CACHE_DIR" ]; then
    CACHE_DIR=$SCRIPT_DIR/cache
fi
case "$CACHE_DIR" in
    /*) ;;
    *) CACHE_DIR=$(pwd)/$CACHE_DIR ;;
esac

PINS_DIR=$SCRIPT_DIR/pins/$NAME
for f in package.json pnpm-workspace.yaml pnpm-lock.yaml; do
    if [ ! -f "$PINS_DIR/$f" ] || [ -L "$PINS_DIR/$f" ]; then
        die "missing pin file (a regular file is required): $PINS_DIR/$f"
    fi
done

NEW=$CACHE_DIR/$NAME.new
OLD=$CACHE_DIR/$NAME.old
DEST=$CACHE_DIR/$NAME

trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
trap cleanup EXIT

# Cache_Dir, dl/ and go.mod (exactly "module cache" and one newline) so that go skips the extracted trees.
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

# Remove what an interrupted earlier run may have left behind.
/bin/rm -rf "$NEW" "$OLD" || die "cannot remove stale $NEW or $OLD"

# Stage in a fresh directory: copy the pins there and install there, so the pins themselves are never touched.
CLEAN_NEW=1
/bin/mkdir "$NEW" || die "cannot create $NEW"
for f in package.json pnpm-workspace.yaml pnpm-lock.yaml; do
    /bin/cp "$PINS_DIR/$f" "$NEW/$f" || die "cannot copy $PINS_DIR/$f"
done

STATUS=0
( cd "$NEW" && "$PNPM" install --frozen-lockfile --ignore-scripts ) </dev/null || STATUS=$?
if [ "$STATUS" -ne 0 ]; then
    die "pnpm install failed with status $STATUS; $DEST left unchanged"
fi

# Swap in: opencode -> opencode.old, opencode.new -> opencode, remove opencode.old.
if [ -e "$DEST" ] || [ -L "$DEST" ]; then
    /bin/mv "$DEST" "$OLD" || die "cannot move $DEST aside"
fi
if ! /bin/mv "$NEW" "$DEST"; then
    /bin/mv "$OLD" "$DEST" 2>/dev/null || :
    die "cannot move $NEW to $DEST"
fi
CLEAN_NEW=0
/bin/rm -rf "$OLD" || die "cannot remove $OLD"

printf '%s: staged %s\n' "$PROG" "$DEST"
exit 0
