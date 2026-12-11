#!/usr/bin/env bash
# sqlmap-hybird automatic installer — Linux, macOS, Termux (Android, non-root), WSL.
#
#   curl -fsSL https://raw.githubusercontent.com/XbibzOfficial777/sqlmap-hybird/main/install.sh | bash
#   ./install.sh --prefix ~/.local --from-source
#   ./install.sh --uninstall
#
# The installer never requires root. Prebuilt binaries are used when available;
# otherwise it builds from source (needs Go + Rust, which it can install).
set -euo pipefail

# Single source of truth: the VERSION file at the repo root. A published tag also
# overrides this (scripts/release.sh passes XQLMAP_VERSION), so a stale default can
# never make "curl | bash" fetch the wrong archive.
VERSION="${XQLMAP_VERSION:-$(cat "$(dirname "${BASH_SOURCE[0]:-$0}")/VERSION" 2>/dev/null || echo 3.2.3)}"
# Override with XQLMAP_REPO=<owner>/<repo> if you publish from a fork.
REPO="${XQLMAP_REPO:-XbibzOfficial777/sqlmap-hybird}"
PREFIX="${PREFIX:-$HOME/.local}"
BINDIR="$PREFIX/bin"
SHAREDIR="$PREFIX/share/xqlmap"
FROM_SOURCE=0
UNINSTALL=0
ASSUME_YES=0

C_RED=$'\033[91m'; C_GRN=$'\033[92m'; C_YEL=$'\033[93m'; C_CYN=$'\033[96m'; C_RST=$'\033[0m'
say()  { printf '%s==>%s %s\n' "$C_CYN" "$C_RST" "$*"; }
ok()   { printf '%s  ok%s %s\n' "$C_GRN" "$C_RST" "$*"; }
warn() { printf '%swarn%s %s\n' "$C_YEL" "$C_RST" "$*"; }
die()  { printf '%serr %s %s\n' "$C_RED" "$C_RST" "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --from-source) FROM_SOURCE=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    -h|--help)
      sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

BINDIR="$PREFIX/bin"
SHAREDIR="$PREFIX/share/xqlmap"

# ---------------------------------------------------------------- platform
OS="$(uname -s)"; ARCH="$(uname -m)"
case "$OS" in
  Linux)  GOOS=linux ;;
  Darwin) GOOS=darwin ;;
  *) die "unsupported OS: $OS (Windows users: build with WSL or use the .exe release asset)" ;;
esac
case "$ARCH" in
  x86_64|amd64) GOARCH=amd64 ;;
  aarch64|arm64) GOARCH=arm64 ;;
  armv8l) GOARCH=arm64 ;;
  # armv7l is a 32-bit userland: labelling it arm64 installs a binary the
  # kernel refuses to run. There is no published arm 32-bit asset, so say so.
  armv7l) die "32-bit ARM (armv7l) is not supported by the prebuilt assets; build from source on a 64-bit system or use the Termux package" ;;
  *) die "unsupported architecture: $ARCH" ;;
esac
IS_TERMUX=0
if [[ -n "${TERMUX_VERSION:-}" ]] || [[ "$PREFIX" == *com.termux* ]]; then
  IS_TERMUX=1
  # Termux: install into the app prefix, not ~/.local
  BINDIR="${PREFIX}/bin"
fi

if [[ $UNINSTALL -eq 1 ]]; then
  say "uninstalling xqlmap"
  # Every path the installer can create has to be listed here, or "uninstall"
  # leaves a working `shy` behind and a dead PATH export in three shells.
  rm -f "$BINDIR/xqlmap" "$BINDIR/shy"
  rm -rf "$SHAREDIR"
  for rc in "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.zshrc" "$HOME/.profile"; do
    [[ -f "$rc" ]] || continue
    if grep -q '# >>> xqlmap >>>' "$rc" 2>/dev/null; then
      sed -i.bak '/# >>> xqlmap >>>/,/# <<< xqlmap <<</d' "$rc" && rm -f "$rc.bak"
      ok "cleaned $(basename "$rc")"
    fi
  done
  fishrc="$HOME/.config/fish/config.fish"
  if [[ -f "$fishrc" ]] && grep -q xqlmap "$fishrc" 2>/dev/null; then
    sed -i.bak '/xqlmap/d' "$fishrc" && rm -f "$fishrc.bak"
    ok "cleaned config.fish"
  fi
  ok "removed xqlmap from $PREFIX"
  exit 0
fi

say "xqlmap installer ${VERSION} — target ${GOOS}/${GOARCH}$([[ $IS_TERMUX -eq 1 ]] && echo ' (Termux)')"
[[ $ASSUME_YES -eq 1 ]] && say "non-interactive (-y)"

# ---------------------------------------------------------------- deps
need() { command -v "$1" >/dev/null 2>&1; }

pkg_install() {
  local pkgs=("$@")
  if need apt-get; then
    sudo_apt && sudo apt-get install -y "${pkgs[@]}"
  elif need pkg; then           # Termux
    pkg install -y "${pkgs[@]}"
  elif need dnf; then
    sudo_maybe dnf install -y "${pkgs[@]}"
  elif need yum; then
    sudo_maybe yum install -y "${pkgs[@]}"
  elif need pacman; then
    sudo_maybe pacman -Sy --noconfirm "${pkgs[@]}"
  elif need apk; then
    sudo_maybe apk add "${pkgs[@]}"
  elif need brew; then
    brew install "${pkgs[@]}"
  else
    warn "no supported package manager; install manually: ${pkgs[*]}"
    return 1
  fi
}

sudo_maybe() {
  if [[ $EUID -eq 0 ]] || [[ $IS_TERMUX -eq 1 ]]; then "$@"; else sudo "$@"; fi
}
sudo_apt() {
  # `sudo apt-get update` fails outright in a rootless container that has
  # apt-get but no sudo; the direct call is the correct one there.
  if need sudo; then sudo apt-get update -y >/dev/null; else apt-get update -y >/dev/null; fi
}

install_rust() {
  say "installing Rust toolchain (rustup)"
  curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal >/dev/null
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
  ok "rust $(rustc --version)"
}

install_go() {
  say "installing Go"
  if need pkg && [[ $IS_TERMUX -eq 1 ]]; then
    pkg_install golang
  elif need brew; then
    brew install go
  else
    local gv="1.24.4"
    local tarball="go${gv}.${GOOS}-${GOARCH}.tar.gz"
    curl -fsSL "https://go.dev/dl/${tarball}" -o /tmp/go.tgz
    rm -rf /tmp/goroot && mkdir -p /tmp/goroot
    tar -C /tmp/goroot -xzf /tmp/go.tgz
    mkdir -p "$PREFIX/lib"
    rm -rf "$PREFIX/lib/go"
    mv /tmp/goroot/go "$PREFIX/lib/go"
    export PATH="$PREFIX/lib/go/bin:$PATH"
  fi
  ok "go $(go version)"
}

# ---------------------------------------------------------------- install path
install_binary() {
  # Two artefacts are published per platform:
  #   xqlmap_<ver>_<os>_<arch>.tar.gz        full engine (Rust kernel linked)
  #   xqlmap_<ver>_<os>_<arch>_nocgo.tar.gz  portable, kernel-free fallback
  local base="https://github.com/${REPO}/releases/download/v${VERSION}"
  local name="xqlmap_${VERSION}_${GOOS}_${GOARCH}"
  local url="$base/${name}.tar.gz"
  local variant="full"
  say "downloading prebuilt binary"
  TMPDIR_XQ="$(mktemp -d)"
  trap 'rm -rf "$TMPDIR_XQ"' EXIT
  if ! curl -fsSL "$url" -o "$TMPDIR_XQ/xqlmap.tgz" 2>/dev/null; then
    variant="portable"
    url="$base/${name}_nocgo.tar.gz"
    if ! curl -fsSL "$url" -o "$TMPDIR_XQ/xqlmap.tgz" 2>/dev/null; then
      warn "no prebuilt binary for ${GOOS}/${GOARCH} (tried full and portable)"
      return 1
    fi
    warn "using the portable build: detection is functional, but the Rust kernel"
    warn "(tamper/WAF/SQL engine) is unavailable. For full speed: ./install.sh --from-source"
  fi
  # Verify against the release's SHA256SUMS when the file is published. A
  # curl|bash install fetches an executable, so a silent corruption or a
  # swapped asset must not go unnoticed.
  if curl -fsSL "$base/SHA256SUMS" -o "$TMPDIR_XQ/SHA256SUMS" 2>/dev/null; then
    local want got
    want="$(awk -v f="$(basename "$url")" '$2==f || $2=="*"f {print $1}' "$TMPDIR_XQ/SHA256SUMS" | head -1)"
    got="$(sha256sum "$TMPDIR_XQ/xqlmap.tgz" 2>/dev/null | awk '{print $1}')"
    if [[ -n "$want" ]]; then
      if [[ "$want" != "$got" ]]; then
        die "checksum mismatch for $(basename "$url"): expected $want, got $got"
      fi
      ok "checksum verified"
    fi
  else
    warn "release does not publish SHA256SUMS; skipping checksum verification"
  fi
  local extract="$TMPDIR_XQ/extract"
  mkdir -p "$extract"
  tar -C "$extract" -xzf "$TMPDIR_XQ/xqlmap.tgz"
  local bin
  bin="$(find "$extract" -type f -name 'xqlmap*' -perm -u+x | head -1)"
  [[ -n "$bin" ]] || { warn "archive did not contain the binary"; return 1; }
  install -d "$BINDIR"
  install -m 0755 "$bin" "$BINDIR/xqlmap"
  # `shy` is the short interface; it ships in the same archive when present and
  # is built from the same tree, so there is nothing extra to download.
  local shy
  shy="$(find "$extract" -type f -name 'shy*' -perm -u+x | head -1)"
  if [[ -n "$shy" ]]; then
    install -m 0755 "$shy" "$BINDIR/shy"
    ok "installed $BINDIR/shy"
  fi
  ok "installed $BINDIR/xqlmap ($variant build)"
}

build_from_source() {
  say "building from source"
  if ! need go;   then install_go;   fi
  if ! need cargo; then install_rust; fi

  local src="/tmp/xqlmap-src"
  rm -rf "$src"
  if [[ -f "$(dirname "$0")/go.mod" ]]; then
    src="$(cd "$(dirname "$0")" && pwd)"
    say "using local checkout: $src"
  else
    need git || pkg_install git
    git clone --depth 1 "https://github.com/${REPO}.git" "$src"
  fi

  (
    cd "$src"
    # The build stamps VERSION into the binary, so the fallback below is what
    # `--version` reports. Reading the checkout's VERSION file keeps a source
    # install from claiming whichever release number happens to be in the script.
    if [[ -z "${XQLMAP_VERSION:-}" ]] && [[ -f VERSION ]]; then
      VERSION="$(tr -d '[:space:]' < VERSION)"
    fi
    say "compiling Rust kernel"
    ( cd kernel && cargo build --release )
    install -d internal/kernel/native/linux/amd64
    install -d internal/kernel/native/${GOOS}/${GOARCH}
    cp kernel/target/release/libxqlmap_kernel.a "internal/kernel/native/${GOOS}/${GOARCH}/" 2>/dev/null || true
    cp kernel/target/release/libxqlmap_kernel.a internal/kernel/native/linux/amd64/ 2>/dev/null || true
    say "compiling Go orchestrator"
    CGO_ENABLED=1 go build -trimpath \
      -ldflags "-s -w -X github.com/xqlmap/xqlmap/internal/cli.Version=${VERSION} -X github.com/xqlmap/xqlmap/internal/cli.BuildInfo=from-source" \
      -o "$BINDIR/xqlmap" ./cmd/xqlmap
    say "compiling shy (short interface)"
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$BINDIR/shy" ./cmd/shy
  )
  ok "built $BINDIR/xqlmap"
}

mkdir -p "$BINDIR"

if [[ $FROM_SOURCE -eq 1 ]] || [[ $IS_TERMUX -eq 1 ]]; then
  build_from_source
else
  install_binary || build_from_source
fi

# ---------------------------------------------------------------- share data
install -d "$SHAREDIR"
if [[ -n "${src:-}" ]] && [[ -d "$src/tamper" ]]; then
  cp -r "$src/tamper" "$SHAREDIR/" 2>/dev/null || true
fi

# ---------------------------------------------------------------- PATH + rc
add_to_path() {
  local rc="$1" block
  [[ -f "$rc" ]] || touch "$rc"
  if grep -q '# >>> xqlmap >>>' "$rc" 2>/dev/null; then
    ok "$(basename "$rc") already configured"
    return
  fi
  # Built as one $'...' string: mixing quoting modes here is how a literal
  # backslash-n ended up in people's rc files instead of a newline.
  block=$(printf '\n# >>> xqlmap >>>\nexport PATH="%s:$PATH"\n# <<< xqlmap <<<\n' "$BINDIR")
  printf '%s' "$block" >> "$rc"
  ok "updated $(basename "$rc")"
}
case "${SHELL##*/}" in
  zsh) add_to_path "$HOME/.zshrc" ;;
  bash) add_to_path "$HOME/.bashrc"; [[ -f "$HOME/.bash_profile" ]] && add_to_path "$HOME/.bash_profile" ;;
  fish)
    mkdir -p "$HOME/.config/fish"
    grep -q xqlmap "$HOME/.config/fish/config.fish" 2>/dev/null || \
      echo "set -gx PATH \"$BINDIR\" \$PATH" >> "$HOME/.config/fish/config.fish"
    ok "updated config.fish" ;;
  *) add_to_path "$HOME/.profile" ;;
esac

export PATH="$BINDIR:$PATH"

# ---------------------------------------------------------------- verify
say "verifying installation"
if "$BINDIR/xqlmap" --selftest >/dev/null 2>&1; then
  ok "kernel linked and self-test passed"
elif "$BINDIR/xqlmap" --version 2>/dev/null | grep -q "kernel unlinked"; then
  warn "portable build installed (no Rust kernel). Re-run with --from-source for the full engine."
else
  # The binary is on disk but does not run: keep it (the user may want to
  # inspect it) and fail, so CI and packaging scripts notice.
  die "self-test failed — run: $BINDIR/xqlmap --doctor"
fi
"$BINDIR/xqlmap" --version

cat <<EOF

${C_GRN}Installation complete.${C_RST}

  binary : $BINDIR/xqlmap
  data   : $SHAREDIR

  Restart your shell (or: export PATH="$BINDIR:\$PATH") then try:

    xqlmap --selftest
    xqlmap -u "http://target/page.php?id=1" --batch
    xqlmap -u "http://target" --auto
    xqlmap -u "http://target" --spider --dump-params

  Uninstall: $0 --uninstall
EOF
