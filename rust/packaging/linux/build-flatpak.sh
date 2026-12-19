#!/usr/bin/env bash
# Builds a self-contained single-file HoneyCrypt Linux .flatpak bundle.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
RUST_DIR="$REPO_ROOT/rust"
OUT_DIR="$SCRIPT_DIR/out"
BUILD_DIR="$SCRIPT_DIR/build-dir"
OSTREE_REPO="$SCRIPT_DIR/repo"
VERSION="${HONEYCRYPT_VERSION:-1.2.0}"
ARCH="$(uname -m)"

mkdir -p "$OUT_DIR"

echo "[1/3] Vendoring Cargo dependencies for offline Flatpak sandbox build..."
(cd "$REPO_ROOT" && cargo vendor --manifest-path "$RUST_DIR/Cargo.toml" "$REPO_ROOT/vendor" >/dev/null)
trap 'rm -rf "$REPO_ROOT/vendor"' EXIT

echo "[2/3] Building Flatpak via flatpak-builder..."
flatpak-builder \
    --force-clean \
    --disable-rofiles-fuse \
    --repo="$OSTREE_REPO" \
    "$BUILD_DIR" \
    "$SCRIPT_DIR/io.github.adikul1023.HoneyCrypt.yml"

echo "[3/3] Exporting self-contained .flatpak bundle..."
OUT_BUNDLE="$OUT_DIR/HoneyCrypt-v${VERSION}-${ARCH}.flatpak"
flatpak build-bundle \
    "$OSTREE_REPO" \
    "$OUT_BUNDLE" \
    io.github.adikul1023.HoneyCrypt
echo "[OK] Self-contained Flatpak bundle created -> $OUT_BUNDLE"
