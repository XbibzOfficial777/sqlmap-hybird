#!/usr/bin/env bash
# Build the Rust kernel for one or more target triples and stage the static
# archive where cgo expects it: internal/kernel/native/<goos>_<goarch>/.
#
#   ./scripts/build-kernel.sh                 # host only
#   ./scripts/build-kernel.sh all             # every installable target
#   TRIPLES="x86_64-unknown-linux-musl" ./scripts/build-kernel.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KERNEL="$ROOT/kernel"
STAGE="$ROOT/internal/kernel/native"

# triple -> goos/goarch (must match Go's GOOS/GOARCH pair used by cgo)
triple_go() {
  case "$1" in
    x86_64-unknown-linux-gnu)   echo "linux amd64" ;;
    x86_64-unknown-linux-musl)  echo "linux amd64" ;;
    aarch64-unknown-linux-gnu)  echo "linux arm64" ;;
    aarch64-unknown-linux-musl) echo "linux arm64" ;;
    aarch64-linux-android)      echo "android arm64" ;;
    armv7-linux-androideabi)    echo "android arm" ;;
    x86_64-apple-darwin)        echo "darwin amd64" ;;
    aarch64-apple-darwin)       echo "darwin arm64" ;;
    x86_64-pc-windows-gnu)      echo "windows amd64" ;;
    aarch64-pc-windows-gnullvm) echo "windows arm64" ;;
    *) echo "" ;;
  esac
}

host_triple() {
  local arch os
  arch="$(uname -m)"
  os="$(uname -s)"
  case "$os:$arch" in
    Linux:x86_64)  echo "x86_64-unknown-linux-gnu" ;;
    Linux:aarch64) echo "aarch64-unknown-linux-gnu" ;;
    Linux:arm64)   echo "aarch64-unknown-linux-gnu" ;;
    Darwin:x86_64) echo "x86_64-apple-darwin" ;;
    Darwin:arm64)  echo "aarch64-apple-darwin" ;;
    *) echo "" ;;
  esac
}

# Linux uses the *gnu* triple, not musl: cgo links the archive with the system
# linker, and a musl-built archive cannot be linked against glibc objects. The
# previous list shipped musl, so every Linux release either failed to link or
# silently produced a binary nobody had tested.
#
# Windows GNU is the only cross-linkable Windows triple on Linux runners
# (gnullvm needs a full LLVM lld setup); android needs the NDK and is therefore
# not part of the portable release matrix.
ALL_TRIPLES=(
  x86_64-unknown-linux-gnu
  aarch64-unknown-linux-gnu
  x86_64-apple-darwin
  aarch64-apple-darwin
  x86_64-pc-windows-gnu
)

if [[ "${1:-}" == "all" ]]; then
  TRIPLES="${TRIPLES:-${ALL_TRIPLES[*]}}"
else
  TRIPLES="${TRIPLES:-$(host_triple)}"
fi

if ! command -v cargo >/dev/null; then
  echo "error: cargo not found — install Rust: https://rustup.rs" >&2
  exit 1
fi

built=0
for triple in $TRIPLES; do
  read -r goos goarch <<<"$(triple_go "$triple")"
  if [[ -z "${goos:-}" ]]; then
    echo "skip $triple (unknown mapping)" >&2
    continue
  fi
  echo "==> kernel: $triple  -> $goos/$goarch"
  if ! rustup target list --installed 2>/dev/null | grep -qx "$triple"; then
    echo "    target not installed, trying rustup target add..." >&2
    rustup target add "$triple" >/dev/null 2>&1 || {
      echo "    skip $triple (rustup unavailable or target unsupported)" >&2
      continue
    }
  fi
  # musl targets want a static CRT (kept for anyone who asks for them by name).
  if [[ "$triple" == *musl* ]]; then
    export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static"
  fi
  # the mingw linker must be reachable for windows-gnu
  if [[ "$triple" == *windows-gnu* ]] && ! command -v x86_64-w64-mingw32-gcc >/dev/null; then
    echo "    warning: x86_64-w64-mingw32-gcc not found; the go link step will fail" >&2
  fi
  if ! (cd "$KERNEL" && cargo build --release --target "$triple"); then
    echo "    skip $triple (build failed — cross toolchain missing?)" >&2
    continue
  fi

  lib="$KERNEL/target/$triple/release/libxqlmap_kernel.a"
  if [[ -z "$lib" ]]; then
    echo "    skip $triple (no staticlib produced)" >&2
    continue
  fi
  install -d "$STAGE/$goos/$goarch"
  cp "$lib" "$STAGE/$goos/$goarch/libxqlmap_kernel.a"
  echo "    staged -> internal/kernel/native/$goos/$goarch/"
  built=$((built+1))
done

if [[ $built -eq 0 ]]; then
  echo "error: no kernel archive built" >&2
  exit 1
fi
echo "ok: $built kernel archive(s) staged"
