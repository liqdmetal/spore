#!/usr/bin/env bash
# release-reproduce.sh — rebuild a release's six binaries from its tag and
# compare their sha256 with the published assets.
#
# A release is only auditable if the bytes in it can be rebuilt from the source
# they claim to come from. The release workflow builds each target on a Linux
# runner with:
#
#   GOTOOLCHAIN=go<version from go.mod> GOOS=<os> GOARCH=<arch> CGO_ENABLED=0 \
#     go build -trimpath -ldflags "-s -w -X main.version=<tag>" ./cmd/spore/
#
# from a checkout of the tag (so Go's VCS stamp records the tag's commit). This
# script does the same rebuild from `git worktree add --detach <tag>` on the
# machine it runs on, and compares every digest with the files already in
# --artifacts — a directory holding the six release assets (release page,
# `gh release download <tag>`, or the cache the provenance check uses).
#
#   bash scripts/release-reproduce.sh --tag vX.Y.Z --artifacts DIR
#   bash scripts/release-reproduce.sh --tag vX.Y.Z        # print the digests
#
# Measured 2026-12-27 for v0.16.0 on a Windows amd64 host (Go 1.27.1 via
# GOTOOLCHAIN): all six binaries matched the published assets byte for byte.
#
# Exit codes: 0 every rebuilt digest matches (or the digests were printed with
# no --artifacts to compare), 1 a digest differs, 2 cannot check (no git, tag
# missing, toolchain or build failure, artifacts incomplete), 3 usage.
set -euo pipefail

SLUG="liqdmetal/spore"
ASSETS="spore-darwin-amd64 spore-darwin-arm64 spore-linux-amd64 spore-linux-arm64 spore-windows-amd64.exe spore-windows-arm64.exe"
TAG=""
ARTIFACTS=""
GOVER=""
QUIET=0

usage() {
  cat <<'USAGE'
usage: bash scripts/release-reproduce.sh [--tag vX.Y.Z] [--artifacts DIR]
                                         [--go VERSION] [--quiet]

  --tag vX.Y.Z     release to rebuild (default: newest docs/RELEASES.md heading)
  --artifacts DIR  directory holding the six published assets to compare with
                   (without it the rebuilt digests are printed and nothing is
                   compared)
  --go VERSION     Go toolchain to build with (default: the `go` directive of
                   go.mod at that tag, via GOTOOLCHAIN)
  --quiet          print nothing except differences and a final summary line
  -h, --help       this text
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --tag)
      shift
      TAG="${1:-}"
      [ -n "$TAG" ] || { echo "release-reproduce: --tag needs a value" >&2; exit 3; }
      ;;
    --artifacts)
      shift
      ARTIFACTS="${1:-}"
      [ -n "$ARTIFACTS" ] || { echo "release-reproduce: --artifacts needs a directory" >&2; exit 3; }
      ;;
    --go)
      shift
      GOVER="${1:-}"
      [ -n "$GOVER" ] || { echo "release-reproduce: --go needs a version" >&2; exit 3; }
      ;;
    --quiet)
      QUIET=1
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "release-reproduce: unknown argument: $1 (see --help)" >&2
      exit 3
      ;;
  esac
  shift
done

top=$(git rev-parse --show-toplevel 2>/dev/null) || {
  echo "release-reproduce: not inside a git repository" >&2
  exit 2
}
cd "$top"

if [ -z "$TAG" ]; then
  [ -f docs/RELEASES.md ] || {
    echo "release-reproduce: docs/RELEASES.md is missing — pass --tag" >&2
    exit 2
  }
  # tr -d '\r' everywhere: a Windows checkout hands over CRLF.
  TAG=$(awk '/^## v[0-9]+\.[0-9]+\.[0-9]+/ { sub(/^## +/, ""); print $1; exit }' docs/RELEASES.md | tr -d '\r')
  [ -n "$TAG" ] || {
    echo "release-reproduce: docs/RELEASES.md has no '## vX.Y.Z' heading — pass --tag" >&2
    exit 2
  }
fi

git rev-parse -q --verify "refs/tags/$TAG^{commit}" >/dev/null 2>&1 || {
  echo "release-reproduce: no such tag: $TAG (fetch tags first: git fetch --tags)" >&2
  exit 2
}

if [ -z "$GOVER" ]; then
  GOVER=$(git show "$TAG:go.mod" 2>/dev/null | awk '$1 == "go" { print $2; exit }' | tr -d '\r')
fi
[ -n "$GOVER" ] || {
  echo "release-reproduce: cannot read the go directive from $TAG:go.mod (pass --go)" >&2
  exit 2
}

if [ -n "$ARTIFACTS" ]; then
  [ -d "$ARTIFACTS" ] || {
    echo "release-reproduce: no such directory: $ARTIFACTS" >&2
    exit 2
  }
  missing=""
  for a in $ASSETS; do
    [ -f "$ARTIFACTS/$a" ] || missing="$missing $a"
  done
  if [ -n "$missing" ]; then
    echo "release-reproduce: $ARTIFACTS is missing:$missing" >&2
    exit 2
  fi
fi

note() { [ "$QUIET" -eq 1 ] || echo "$@"; }

# mktemp paths are MSYS-style on Git for Windows (/tmp/...), which a native git
# does not translate; `pwd -W` hands back C:/... there and is ignored where it
# does not exist.
work=$(cd "$(mktemp -d)" && (pwd -W 2>/dev/null || pwd))
src="$work/src"
cleanup() {
  git worktree remove --force "$src" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

git worktree add --detach --quiet "$src" "$TAG" || {
  echo "release-reproduce: cannot check out $TAG into a scratch worktree" >&2
  exit 2
}

note "release-reproduce: $TAG rebuilt with Go $GOVER (GOTOOLCHAIN=go$GOVER)"

matched=0
mismatch=0
for a in $ASSETS; do
  rest=${a#spore-}
  goos=${rest%%-*}
  goarch=${rest#*-}
  goarch=${goarch%.exe}
  out="$work/$a"
  if ! (cd "$src" && GOTOOLCHAIN="go$GOVER" GOFLAGS= GOWORK=off GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 \
        go build -trimpath -ldflags "-s -w -X main.version=$TAG" -o "$out" ./cmd/spore/); then
    echo "release-reproduce: build failed for $a ($goos/$goarch) with Go $GOVER" >&2
    exit 2
  fi
  got=$(sha256sum "$out" | cut -d' ' -f1 | tr -d '\r')
  if [ -z "$ARTIFACTS" ]; then
    echo "$got  $a"
    continue
  fi
  want=$(sha256sum "$ARTIFACTS/$a" | cut -d' ' -f1 | tr -d '\r')
  if [ "$got" = "$want" ]; then
    matched=$((matched + 1))
    note "  ok  $a  $got"
  else
    mismatch=$((mismatch + 1))
    echo "DIFF  $a" >&2
    echo "      rebuilt: $got" >&2
    echo "      release: $want" >&2
  fi
done

if [ -z "$ARTIFACTS" ]; then
  echo "release-reproduce: printed 6 rebuilt digests; nothing was compared (pass --artifacts DIR to compare)"
  exit 0
fi
if [ "$mismatch" -gt 0 ]; then
  echo "release-reproduce: $mismatch of 6 rebuilt binaries DIFFER from the $TAG assets" >&2
  exit 1
fi
echo "release-reproduce: all $matched of 6 rebuilt binaries match the $TAG release ($SLUG)"
