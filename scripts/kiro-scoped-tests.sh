#!/bin/sh
# Kiro Stop hook (.kiro/hooks/on-stop.json); also runnable by hand from the project root.
# Runs `go test -race` on the packages that have a .go file changed since HEAD (including
# deleted files, if the directory still exists) or an untracked .go file. Packages under
# testdata/, vendor/ and image/cache/ are skipped.
# Nothing to test or all passing: no output, exit 0. Failures: the last 80 lines of output on
# stderr, exit 1 (Kiro passes stderr to the agent).
set -u

exec </dev/null # the hook's JSON event arrives on stdin; nothing here should read it
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Library/Developer/CommandLineTools}"

[ -f go.mod ] || exit 0
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 0
if ! command -v go >/dev/null 2>&1; then
  echo "kiro-scoped-tests: go not found on PATH" >&2
  exit 1
fi

if git rev-parse -q --verify HEAD >/dev/null 2>&1; then
  files=$({
    git diff --name-only -z --relative HEAD
    git ls-files -z --others --exclude-standard
  } | tr '\0' '\n')
else # no commits yet: everything is new
  files=$(git ls-files -z --cached --others --exclude-standard | tr '\0' '\n')
fi

# Reads changed file names on stdin; prints one ./dir per package worth testing.
# (A function rather than an inline $(...) block: macOS /bin/sh, bash 3.2, mis-parses `case`
# patterns inside command substitutions.)
package_dirs() {
  while IFS= read -r f; do
    case "$f" in
      testdata/* | */testdata/* | vendor/* | */vendor/* | image/cache/*) continue ;;
      *.go) ;;
      *) continue ;;
    esac
    d=$(dirname "$f")
    ls "$d"/*.go >/dev/null 2>&1 || continue # also skips a directory that no longer exists
    case "$d" in
      .) printf '.\n' ;;
      *) printf './%s\n' "$d" ;;
    esac
  done
}

pkgs=$(printf '%s\n' "$files" | package_dirs | sort -u)

[ -n "$pkgs" ] || exit 0

set -f # no globbing when the unquoted $pkgs is split below
# shellcheck disable=SC2086
if ! out=$(go test -race -timeout 5m $pkgs 2>&1); then
  printf 'go test -race failed in packages changed since HEAD:\n' >&2
  printf '%s\n' "$out" | tail -n 80 >&2
  exit 1
fi
exit 0
