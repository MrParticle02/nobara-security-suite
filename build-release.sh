#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-v1.0.0}"
PKG_NAME="nobara-security-suite-${VERSION}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIST_DIR="$ROOT_DIR/dist"
STAGE_DIR="$DIST_DIR/$PKG_NAME"

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

echo "==> Packaging $PKG_NAME..."
git -C "$ROOT_DIR" archive --format=tar HEAD | tar -x -C "$STAGE_DIR"

# Ensure executable flags on installer scripts
chmod +x "$STAGE_DIR/install.sh" "$STAGE_DIR/uninstall.sh"

cd "$DIST_DIR"
tar -czf "${PKG_NAME}.tar.gz" "$PKG_NAME"
sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256"
rm -rf "$STAGE_DIR"

echo "==> Build complete:"
ls -lh "$DIST_DIR/${PKG_NAME}.tar.gz" "$DIST_DIR/${PKG_NAME}.tar.gz.sha256"
