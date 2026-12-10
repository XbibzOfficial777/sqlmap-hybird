#!/usr/bin/env bash
# Cross-compile xqlmap for every supported platform into dist/.
#
# Each Go target needs the Rust kernel staged (make cross / build-kernel.sh all)
# and a C cross compiler for cgo. The portable (`_nocgo`) variant needs neither,
# so it is always produced — install.sh falls back to it.
#
# Environment:
#   XQLMAP_VERSION   version stamped into the binary (default: git describe)
#   XQLMAP_PAIRS     restrict targets, e.g. "linux/amd64"
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
VERSION="${XQLMAP_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo 3.1.0)}"
VERSION="${VERSION#v}"
BUILD_INFO="${BUILD_INFO:-$(git rev-parse --short HEAD 2>/dev/null || echo dev)}"
LDFLAGS="-s -w -X github.com/xqlmap/xqlmap/internal/cli.Version=$VERSION -X github.com/xqlmap/xqlmap/internal/cli.BuildInfo=$BUILD_INFO"
OUT="$ROOT/dist"
mkdir -p "$OUT"

# goos/goarch/linker used by cgo
targets=(
  "linux   amd64  x86_64-linux-gnu-gcc      "
  "linux   arm64  aarch64-linux-gnu-gcc     "
)
# windows is portable-only: the mingw linker shipped on stock runners cannot
# resolve the futex symbols (WaitOnAddress/WakeByAddress*) that Rust's std
# needs, so a cgo build fails to link. install.sh prefers the full archive and
# falls back to the portable one, so Windows users still get a binary.

# macOS binaries are pure Go (no cgo): osxcross is not available on a stock
# runner, and the old fallback looked for a compiler that never exists, so the
# macOS artefacts were silently missing from every release. install.sh prefers
# the full build and falls back to this one, so macOS users still get a binary.
nogc_targets=("darwin amd64" "darwin arm64" "windows amd64")

fail=0

# pack <name> <dir> — one tarball containing xqlmap and shy
pack() {
  ( cd "$1" && tar -czf "../$2.tar.gz" * )
  rm -rf "$1"
  printf '    dist/%s.tar.gz\n' "$2"
}

# full build for one pair: cgo + staged kernel
full_target() {
  local goos="$1" goarch="$2" cc="$3"
  if [[ ! -d "internal/kernel/native/$goos/$goarch" ]]; then
    printf 'skip %s/%s (kernel not staged: run `scripts/build-kernel.sh all`)\n' "$goos" "$goarch"
    return 0
  fi
  if ! command -v "$cc" >/dev/null 2>&1; then
    printf 'skip %s/%s (no cross compiler %s)\n' "$goos" "$goarch" "$cc"
    return 0
  fi
  local name="xqlmap_${VERSION}_${goos}_${goarch}"
  local bin="xqlmap" shy="shy"
  [[ "$goos" == "windows" ]] && { bin="xqlmap.exe"; shy="shy.exe"; }
  printf '==> %s/%s (full)\n' "$goos" "$goarch"
  if ! CGO_ENABLED=1 GOOS="$goos" GOARCH="$goarch" CC="$cc" \
      go build -trimpath -ldflags "$LDFLAGS" -o "$OUT/$name/$bin" ./cmd/xqlmap; then
    printf 'fail %s/%s\n' "$goos" "$goarch" >&2
    fail=1
    return 0
  fi
  # shy is a thin launcher: same target, no cgo needed
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags "-s -w" \
    -o "$OUT/$name/$shy" ./cmd/shy
  pack "$OUT/$name" "$name"
}

# portable build: no cgo, no kernel — the fallback install.sh downloads
portable_target() {
  local goos="$1" goarch="$2"
  local name="xqlmap_${VERSION}_${goos}_${goarch}_nocgo"
  local bin="xqlmap" shy="shy"
  [[ "$goos" == "windows" ]] && { bin="xqlmap.exe"; shy="shy.exe"; }
  printf '==> %s/%s (portable)\n' "$goos" "$goarch"
  if CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
      go build -trimpath -ldflags "$LDFLAGS" -o "$OUT/$name/$bin" ./cmd/xqlmap && \
     CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
      go build -trimpath -ldflags "-s -w" -o "$OUT/$name/$shy" ./cmd/shy; then
    pack "$OUT/$name" "$name"
  else
    printf 'fail %s/%s (portable)\n' "$goos" "$goarch" >&2
    fail=1
  fi
}

for t in "${targets[@]}"; do
  read -r goos goarch cc _ <<<"$t"
  full_target "$goos" "$goarch" "$cc"
done

# On the release runner every linux/windows kernel is staged and its linker is
# installed. Any pair that could not be built here is recorded, and
# verify-release.sh decides whether that is fatal.

for t in "${nogc_targets[@]}"; do
  read -r goos goarch <<<"$t"
  portable_target "$goos" "$goarch"
done

for t in "${targets[@]}"; do
  read -r goos goarch cc _ <<<"$t"
  portable_target "$goos" "$goarch"
done

[[ $fail -eq 0 ]] || { echo "some targets failed (missing cross linkers?)" >&2; exit 1; }
# The release job sets XQLMAP_STRICT=1: there, a missing full build is a bug.
# Locally it is expected (no cross compilers) and only the portable set is made.
if [[ "${XQLMAP_STRICT:-0}" == "1" ]]; then
  for t in "${targets[@]}"; do
    read -r goos goarch _ <<<"$t"
    if [[ ! -f "$OUT/xqlmap_${VERSION}_${goos}_${goarch}.tar.gz" ]]; then
      printf 'strict: missing full build for %s/%s\n' "$goos" "$goarch" >&2
      fail=1
    fi
  done
  [[ $fail -eq 0 ]] || exit 1
fi
echo "dist complete"
