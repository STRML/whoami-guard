#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_SRC="$ROOT/target/release/whoami-guard"
DEST_DIR="${WHOAMI_GUARD_BIN_DIR:-$HOME/.local/bin}"
DEST_BIN="$DEST_DIR/whoami-guard"

if [[ ! -x "$BIN_SRC" ]]; then
  echo "Building release binary..."
  (cd "$ROOT" && cargo build --release)
fi

mkdir -p "$DEST_DIR"
tmp="$DEST_BIN.new.$$"
cp "$BIN_SRC" "$tmp"
chmod 755 "$tmp"
mv -f "$tmp" "$DEST_BIN"

for name in whoami-guard-hook whoami-guard-allow whoami-guard-codex whoami-guard-shim; do
  ln -sfn "$DEST_BIN" "$DEST_DIR/$name"
done

echo "Installed native whoami-guard ($("$DEST_BIN" --version)):"
ls -lh "$DEST_BIN" "$DEST_DIR"/whoami-guard-{hook,allow,codex,shim}
