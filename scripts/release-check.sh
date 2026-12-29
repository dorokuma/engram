#!/usr/bin/env bash
# Release gate for engram.
#
# Usage: scripts/release-check.sh [--ci]
#   default (gate): requires a clean worktree, validates the single version source
#                   (VERSION / internal/version.Version / CHANGELOG), proves that
#                   -ldflags -X injection takes effect, then runs `make check`.
#   --ci:           allows a dirty worktree and skips `make check` (run it separately),
#                   keeping only the version/CHANGELOG/injection checks.
set -euo pipefail

MODE="gate"
for arg in "$@"; do
  case "$arg" in
    --ci) MODE="ci" ;;
    -h|--help)
      echo "Usage: $0 [--ci]"
      exit 0
      ;;
    *)
      echo "release-check: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() {
  echo "release-check: FAIL: $*" >&2
  exit 1
}

VERSION_SYMBOL="github.com/dorokuma/engram/internal/version.Version"

# 0. Gate mode requires a clean worktree (--ci tolerates a dirty tree).
if [ "$MODE" = "gate" ]; then
  dirty="$(git status --porcelain)"
  if [ -n "$dirty" ]; then
    echo "release-check: FAIL: working tree is dirty (gate mode requires a clean tree):" >&2
    echo "$dirty" >&2
    exit 1
  fi
fi

# a) VERSION exists and is a single strict-SemVer X.Y.Z line.
[ -f VERSION ] || fail "VERSION file is missing at repository root"
IFS= read -r V < VERSION || fail "VERSION file is missing a trailing newline"
[[ "$V" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "VERSION '${V}' is not a valid SemVer X.Y.Z (no leading zeros, no missing patch segment, no prerelease suffixes)"
printf '%s\n' "$V" | cmp -s - VERSION || fail "VERSION must contain exactly one SemVer line ending with a single LF newline (no CR, no extra lines or trailing text)"

# b) internal/version/version.go default fallback matches VERSION.
default_version="$(sed -nE 's/^var[[:space:]]+Version[[:space:]]*=[[:space:]]*"([^"]*)".*/\1/p' internal/version/version.go)"
[ -n "$default_version" ] || fail "internal/version/version.go must declare a 'var Version = \"...\"' fallback (const is not injectable)"
[ "$default_version" = "$V" ] || fail "internal/version/version.go default (${default_version}) does not match VERSION (${V})"

# c) CHANGELOG.md has a '## [VERSION]' section (anchored at line start, exact heading only).
V_ESC="${V//./\\.}"
grep -qE "^## \\[${V_ESC}\\]([[:space:]]|$)" CHANGELOG.md || fail "CHANGELOG.md is missing a '## [${V}]' section"

# d/e) Build into a private temp dir so nothing is left in the repository.
TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

# d) Prove -ldflags -X injection actually reaches `engram version`.
PROBE_VERSION="9.9.9-probe"
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X ${VERSION_SYMBOL}=${PROBE_VERSION}" \
  -o "${TMP_DIR}/engram-probe" ./cmd/engram
probe_out="$("${TMP_DIR}/engram-probe" version)"
[ "$probe_out" = "engram ${PROBE_VERSION}" ] || fail "-ldflags -X injection not effective: got '${probe_out}', want 'engram ${PROBE_VERSION}'"

# e) Build with the real VERSION and assert the binary reports exactly that version.
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X ${VERSION_SYMBOL}=${V}" \
  -o "${TMP_DIR}/engram-release" ./cmd/engram
release_out="$("${TMP_DIR}/engram-release" version)"
[ "$release_out" = "engram ${V}" ] || fail "built binary reports '${release_out}', want 'engram ${V}'"

cleanup
trap - EXIT
[ ! -e "$TMP_DIR" ] || fail "temporary build directory ${TMP_DIR} was not removed"

# f) Gate mode additionally runs the full repository check suite.
if [ "$MODE" = "gate" ]; then
  echo "release-check: running make check"
  make check
fi

echo "release-check: OK (version ${V}, mode ${MODE})"
