#!/bin/sh
# Installs the Rot8 agent: https://github.com/ini8labs/rot8
#   curl -fsSL https://raw.githubusercontent.com/ini8labs/rot8/main/scripts/install.sh | sh
# (or from your dashboard: curl -fsSL https://<your-dashboard>/install.sh | sh)
# Downloads the build for this machine from GitHub releases, checks its SHA-256, and puts `rot8`
# in /usr/local/bin (or ~/.local/bin when that is not writable). Nothing else is changed.
set -eu
# the dashboard that served this script fills this in; fetched from GitHub it falls back to rot8.ini8labs.tech
DASH="__ROT8_URL__"
served=1
case "$DASH" in __*) DASH="https://rot8.ini8labs.tech"; served=0 ;; esac
REL="https://github.com/ini8labs/rot8/releases/latest/download"
os=$(uname -s); arch=$(uname -m)
case "$os-$arch" in
  Darwin-arm64)               t=aarch64-apple-darwin ;;
  Darwin-x86_64)              t=x86_64-apple-darwin ;;
  Linux-x86_64)               t=x86_64-unknown-linux-gnu ;;
  Linux-aarch64|Linux-arm64)  t=aarch64-unknown-linux-gnu ;;
  *) echo "rot8: no build for $os $arch yet. Run it with Docker instead: docker run --rm ghcr.io/ini8labs/rot8 --help" >&2; exit 1 ;;
esac
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
echo "Downloading rot8 for $t"
curl -fsSL "$REL/rot8-$t.tar.gz" -o "$tmp/rot8.tar.gz"
curl -fsSL "$REL/SHA256SUMS" -o "$tmp/SHA256SUMS"
want=$(grep " rot8-$t.tar.gz\$" "$tmp/SHA256SUMS" | awk '{print $1}')
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$tmp/rot8.tar.gz" | awk '{print $1}'); else got=$(shasum -a 256 "$tmp/rot8.tar.gz" | awk '{print $1}'); fi
if [ -z "$want" ] || [ "$want" != "$got" ]; then echo "rot8: checksum does not match; not installing" >&2; exit 1; fi
tar -xzf "$tmp/rot8.tar.gz" -C "$tmp"
dir=/usr/local/bin
if [ ! -w "$dir" ]; then dir="$HOME/.local/bin"; mkdir -p "$dir"; fi
install -m 0755 "$tmp/rot8" "$dir/rot8"
echo "Installed $dir/rot8 ($("$dir/rot8" --version))"
case ":$PATH:" in *":$dir:"*) ;; *) echo "Add it to your PATH:  export PATH=\"$dir:\$PATH\"" ;; esac
echo
echo "Try it:"
echo "  rot8 check yourcompany.com    # what the internet sees"
echo "  rot8 scan --repos .           # keys, certificates, configs and code in this folder"
if [ "$served" -eq 1 ]; then
  echo
  echo "Then connect this machine to your dashboard, so every scan streams there:"
  echo "  rot8 login --url $DASH"
fi
