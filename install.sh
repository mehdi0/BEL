#!/bin/sh
# BEL installer for macOS and Linux: downloads the latest release, checks its SHA-256 and installs `bel`.
#   curl -fsSL https://raw.githubusercontent.com/mehdi0/BEL/main/install.sh | sh
# Options (environment): BEL_VERSION=1.2.0 to pin a version, BEL_DIR=/usr/local/bin to choose where to install.
set -eu
REPO="mehdi0/BEL"

os=$(uname -s)
case "$os" in
  Darwin) os=macos ;;
  Linux) os=linux ;;
  *) echo "unsupported system: $os (on Windows download the .zip from https://github.com/$REPO/releases)" >&2; exit 1 ;;
esac
arch=$(uname -m)
case "$arch" in
  x86_64|amd64) arch=x86_64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac

if [ -n "${BEL_VERSION:-}" ]; then
  ver="$BEL_VERSION"
else
  ver=$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -n 1)
  [ -n "$ver" ] || { echo "could not find the latest release of $REPO" >&2; exit 1; }
fi

name="bel-$ver-$os-$arch"
url="https://github.com/$REPO/releases/download/v$ver/$name.tar.gz"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "downloading $name"
curl -fsSL "$url" -o "$tmp/$name.tar.gz"
curl -fsSL "$url.sha256" -o "$tmp/$name.tar.gz.sha256"
( cd "$tmp" && if command -v sha256sum >/dev/null 2>&1; then sha256sum -c "$name.tar.gz.sha256"; else shasum -a 256 -c "$name.tar.gz.sha256"; fi ) >/dev/null \
  || { echo "checksum mismatch: download aborted" >&2; exit 1; }
tar -xzf "$tmp/$name.tar.gz" -C "$tmp"

dir="${BEL_DIR:-}"
if [ -z "$dir" ]; then
  if [ -w /usr/local/bin ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
fi
mkdir -p "$dir"
install -m 0755 "$tmp/$name/bel" "$dir/bel"
[ "$os" = macos ] && xattr -d com.apple.quarantine "$dir/bel" 2>/dev/null || true
echo "installed $("$dir/bel" --version) in $dir/bel"
case ":$PATH:" in *":$dir:"*) ;; *) echo "add $dir to your PATH: export PATH=\"$dir:\$PATH\"" ;; esac
echo "try it: bel analyze ."
