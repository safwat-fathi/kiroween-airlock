#!/bin/sh
# Kiro PostFileSave hook (.kiro/hooks/go-check-on-save.json); also runnable by hand.
# Reports gofmt drift and go vet findings for the host build and the Linux guest build.
# Clean: no output, exit 0. Findings: stderr, exit 1 (Kiro passes stderr to the agent).
set -u

cd "$(dirname "$0")/.." || exit 1
exec </dev/null   # the hook's JSON event arrives on stdin; nothing here should read it
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Library/Developer/CommandLineTools}"

[ -f go.mod ] || exit 0
if ! command -v go >/dev/null 2>&1; then
  echo "kiro-go-check: go not found on PATH" >&2
  exit 1
fi

fail=0
report() { printf '%s\n%s\n\n' "$1" "$2" >&2; fail=1; }

src=""
for d in cmd internal; do [ -d "$d" ] && src="$src $d"; done
if [ -n "$src" ]; then
  # shellcheck disable=SC2086
  if ! out=$(gofmt -l $src 2>&1); then
    report "gofmt failed:" "$out"
  elif [ -n "$out" ]; then
    report "gofmt: these files need formatting (run gofmt -w on them):" "$out"
  fi
fi

if ! out=$(go vet ./... 2>&1); then
  report "go vet (darwin/arm64):" "$out"
fi

guest=""
for d in cmd/airlock-init internal/proto; do
  ls "$d"/*.go >/dev/null 2>&1 && guest="$guest ./$d"
done
if [ -n "$guest" ]; then
  # shellcheck disable=SC2086
  if ! out=$(GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet $guest 2>&1); then
    report "go vet (linux/arm64 guest):" "$out"
  fi
fi

exit "$fail"
