#!/usr/bin/env bash
# Cross-compile xqlmap for every supported platform into dist/.
# The Rust kernel must already be staged (make cross) for each target pair.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
VERSION="${XQLMAP_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo 3.1.0)}"
BUILD_INFO="${BUILD_INFO:-$(git rev-parse --short HEAD 2>/dev/null || echo dev)}"
LDFLAGS="-s -w -X github.com/xqlmap/xqlmap/internal/cli.Version=$VERSION -X github.com/xqlmap/xqlmap/internal/cli.BuildInfo=$BUILD_INFO"
OUT="$ROOT/dist"
mkdir -p "$OUT"

# goos/goarch/cc/extra
targets=(
  "linux   amd64  x86_64-linux-gnu-gcc      "
  "linux   arm64  aarch64-linux-gnu-gcc     "
  "darwin  amd64  o64-clang                  "
  "darwin  arm64  oa64-clang                 "
  "windows amd64  x86_64-w64-mingw32-gcc     "
)

fail=0
for t in "${targets[@]}"; do
  read -r goos goarch cc _ <<<"$t"
  if [[ ! -d "internal/kernel/native/$goos/$goarch" ]]; then
    printf 'skip %s/%s (kernel not staged: run `make cross`)\n' "$goos" "$goarch"
    continue
  fi
  printf '==> %s/%s\n' "$goos" "$goarch"
  name="xqlmap_${VERSION}_${goos}_${goarch}"
  bin="xqlmap"
  [[ "$goos" == "windows" ]] && bin="xqlmap.exe"
  if ! CGO_ENABLED=1 GOOS="$goos" GOARCH="$goarch" CC="$cc" \
      go build -trimpath -ldflags "$LDFLAGS" -o "$OUT/$name/$bin" ./cmd/xqlmap; then
    printf 'fail %s/%s\n' "$goos" "$goarch" >&2
    fail=1
    continue
  fi
  # shy is a thin launcher; build it for the same target and ship it alongside
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags "-s -w" \
    -o "$OUT/$name/shy" ./cmd/shy
  [[ "$goos" == "windows" ]] && mv "$OUT/$name/shy" "$OUT/$name/shy.exe"
  ( cd "$OUT/$name" && tar -czf "../${name}.tar.gz" * )
  rm -rf "$OUT/$name"
  printf '    dist/%s.tar.gz\n' "$name"
done

[[ $fail -eq 0 ]] || { echo "some targets failed (missing cross linkers?)" >&2; exit 1; }
echo "dist complete"
