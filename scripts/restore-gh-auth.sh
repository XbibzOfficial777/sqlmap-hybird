#!/usr/bin/env bash
# scripts/restore-gh-auth.sh — re-attach the saved gh/git credentials.
#
# The workspace snapshot drops dot-directories, so both gh's config dir and the
# private copy in .deploy/ can disappear between sessions. This script puts them
# back from whichever copy still exists, without printing the token.
#
#   ./scripts/restore-gh-auth.sh          # restore, then verify
#   ./scripts/restore-gh-auth.sh --check  # verify only
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GH_HOME="${GH_CONFIG_DIR:-$HOME/.gh-config}"
SAVED="$ROOT/.deploy/gh/hosts.yml"
GH_BIN="${GH_BIN:-$(command -v gh || echo "$HOME/.local/bin/gh")}"

check() {
  if [[ -x "$GH_BIN" ]] && GH_CONFIG_DIR="$GH_HOME" "$GH_BIN" auth status >/dev/null 2>&1; then
    echo "gh: authenticated"
    GH_CONFIG_DIR="$GH_HOME" "$GH_BIN" auth status 2>&1 | sed -n '2p'
    return 0
  fi
  if [[ ! -x "$GH_BIN" ]]; then
    echo "gh: binary missing — reinstall: gh_get $GH_VERSION" >&2
    echo "credentials are saved and intact ($SAVED)" >&2
  else
    echo "gh: NOT authenticated" >&2
  fi
  return 1
}

if [[ "${1:-}" == "--check" ]]; then
  check
  exit $?
fi

# Prefer the saved copy: it is the one that survives in the repo.
if [[ -f "$SAVED" ]]; then
  mkdir -p "$GH_HOME"
  install -m 600 "$SAVED" "$GH_HOME/hosts.yml"
  echo "restored $GH_HOME/hosts.yml from .deploy/"
elif [[ -f "$GH_HOME/hosts.yml" ]]; then
  # the reverse direction: keep the repo copy fresh
  mkdir -p "$(dirname "$SAVED")"
  install -m 600 "$GH_HOME/hosts.yml" "$SAVED"
  echo "mirrored $GH_HOME/hosts.yml into .deploy/"
else
  echo "no saved credentials found; run: gh auth login --web" >&2
  exit 1
fi

# git needs to know these are HTTP credentials, not interactive prompts
GH_CONFIG_DIR="$GH_HOME" "$GH_BIN" config set -h github.com git_protocol https >/dev/null 2>&1 || true

check
