#!/usr/bin/env bash
# scripts/check-repo-hygiene.sh — refuse to publish what should not be published.
#
# GitHub warns (and eventually rejects) blobs over 50 MB. The kernel archive is
# ~65 MB and is a build product: it is staged by `make kernel` and by CI, never
# committed. This check exists because that exact file reached the history once.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

LIMIT_MB="${LIMIT_MB:-20}"
fail=0

# 1) no build product may be tracked
# build directories are only build directories at the repository root
mapfile -t tracked < <(git ls-files | grep -E '^(target|bin|dist)/|^(kernel|internal/kernel)/target/|\.(a|so|dylib|exe|zip)$|\.tar\.gz$' || true)
for f in "${tracked[@]:-}"; do
  [[ -n "$f" ]] || continue
  printf 'tracked build artefact: %s\n' "$f" >&2
  fail=1
done

# 2) no blob in history may exceed the limit
big=$(git rev-list --objects --all \
  | git cat-file --batch-check='%(objecttype) %(objectname) %(objectsize) %(rest)' 2>/dev/null \
  | awk -v lim="$((LIMIT_MB*1024*1024))" '$1=="blob" && $3>lim {printf "%.1f MB  %s\n", $3/1048576, $4}')
if [[ -n "$big" ]]; then
  printf 'blobs larger than %s MB in history:\n%s\n' "$LIMIT_MB" "$big" >&2
  fail=1
fi

# 3) no credential files may be tracked
if git ls-files | grep -qE '(^|/)\.(netrc|git-credentials)$|hosts\.yml$|(^|/)\.deploy/'; then
  echo "a credential file is tracked (see .gitignore: .deploy/)" >&2
  fail=1
fi

if [[ $fail -ne 0 ]]; then
  echo "repository hygiene check failed" >&2
  exit 1
fi
echo "repository hygiene: clean"
