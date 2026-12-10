#!/usr/bin/env bash
# Fail the release if dist/ does not contain exactly the artefacts install.sh
# downloads. install.sh asks for:
#   xqlmap_<ver>_<os>_<arch>.tar.gz
#   xqlmap_<ver>_<os>_<arch>_nocgo.tar.gz
# A mismatch here means "curl | bash" breaks for every user, so it is checked
# before the upload step instead of after the release.
set -euo pipefail
DIST="${1:-dist}"
cd "$(dirname "${BASH_SOURCE[0]}")/.."

VERSION="${XQLMAP_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo 3.1.0)}"
VERSION="${VERSION#v}"

# Every platform ships a portable build. The kernel-linked build is required
# only where a stock Linux runner can produce it: macOS needs osxcross and
# Windows fails to link Rust's std against mingw's futex symbols, so those
# platforms ship portable and the README says so.
expected=()
for pair in "linux amd64" "linux arm64" "darwin amd64" "darwin arm64" "windows amd64"; do
  set -- $pair
  expected+=("xqlmap_${VERSION}_$1_$2_nocgo.tar.gz")
done
for pair in "linux amd64" "linux arm64"; do
  set -- $pair
  expected+=("xqlmap_${VERSION}_$1_$2.tar.gz")
done

missing=0
for name in "${expected[@]}"; do
  if [[ ! -f "$DIST/$name" ]]; then
    printf 'missing artefact: %s\n' "$DIST/$name" >&2
    missing=$((missing + 1))
  fi
done

# every archive must actually contain a runnable binary of a plausible size
for f in "$DIST"/*.tar.gz; do
  [[ -e "$f" ]] || continue
  listing="$(tar -tzf "$f")"
  if ! grep -qE 'xqlmap(\.exe)?$' <<<"$listing"; then
    printf 'archive %s has no xqlmap binary (contents: %s)\n' "$f" "$listing" >&2
    missing=$((missing + 1))
  fi
  # `shy` is documented as the short interface; if it is missing from the
  # archive the documented command does not exist for users.
  if ! grep -qE '(^|/)shy(\.exe)?$' <<<"$listing"; then
    printf 'archive %s is missing the shy launcher (contents: %s)\n' "$f" "$listing" >&2
    missing=$((missing + 1))
  fi
  size=$(stat -c %s "$f" 2>/dev/null || stat -f %z "$f")
  if [[ "$size" -lt 1000000 ]]; then
    printf 'archive %s is suspiciously small (%s bytes)\n' "$f" "$size" >&2
    missing=$((missing + 1))
  fi
done

if [[ $missing -gt 0 ]]; then
  printf '\n%d release problem(s); the installer would fail for users\n' "$missing" >&2
  exit 1
fi
echo "release artefacts verified ($(ls "$DIST"/*.tar.gz | wc -l) archives)"
