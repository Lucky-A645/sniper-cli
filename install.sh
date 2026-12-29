#!/bin/sh
set -eu

TARBALL_URL="https://github.com/Lucky-A645/sniper-cli/releases/latest/download/sniper-cli.tgz"

if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js 20+ is required, but 'node' was not found on PATH." >&2
  echo "Install Node.js first (Termux: pkg install nodejs; macOS/Linux: https://nodejs.org)." >&2
  exit 1
fi

NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
case "$NODE_MAJOR" in
  ''|*[!0-9]*) NODE_MAJOR=0 ;;
esac
if [ "$NODE_MAJOR" -lt 20 ]; then
  echo "Error: Node.js 20+ is required (found $(node -v 2>/dev/null || echo 'unknown'))." >&2
  echo "Upgrade Node.js first (Termux: pkg install nodejs; macOS/Linux: https://nodejs.org)." >&2
  exit 1
fi

if ! command -v npm >/dev/null 2>&1; then
  echo "Error: 'npm' was not found on PATH. Install Node.js with npm (Termux: pkg install nodejs)." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sniper-cli.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT
TMP_TGZ="$TMP_DIR/sniper-cli.tgz"

if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$TARBALL_URL" -o "$TMP_TGZ"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$TMP_TGZ" "$TARBALL_URL"
else
  echo "Error: 'curl' or 'wget' is required to download sniper-cli." >&2
  exit 1
fi

npm install -g "$TMP_TGZ"
echo "Installed sniper-cli v0.4.0 — Run: sniper"
