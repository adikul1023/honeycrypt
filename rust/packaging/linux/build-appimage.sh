#!/usr/bin/env bash
# Builds HoneyCrypt Linux x86_64 AppImage (bundles both honeycrypt-gui and honeycrypt-rs CLI).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUST_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="$SCRIPT_DIR/out"
APPDIR="$SCRIPT_DIR/AppDir"
VERSION="${HONEYCRYPT_VERSION:-1.2.0}"
ARCH="$(uname -m)"

mkdir -p "$OUT_DIR"
rm -rf "$APPDIR"
mkdir -p \
    "$APPDIR/usr/bin" \
    "$APPDIR/usr/share/applications" \
    "$APPDIR/usr/share/icons/hicolor/scalable/apps" \
    "$APPDIR/usr/share/metainfo"

echo "[1/4] Building Rust release binaries..."
cargo build --release --manifest-path "$RUST_DIR/Cargo.toml"

install -Dm755 "$RUST_DIR/target/release/honeycrypt-gui" "$APPDIR/usr/bin/honeycrypt-gui"
install -Dm755 "$RUST_DIR/target/release/honeycrypt-rs" "$APPDIR/usr/bin/honeycrypt-rs"

echo "[2/4] Installing desktop integration & icon..."
install -Dm644 "$SCRIPT_DIR/io.github.adikul1023.HoneyCrypt.desktop" \
    "$APPDIR/io.github.adikul1023.HoneyCrypt.desktop"
install -Dm644 "$SCRIPT_DIR/io.github.adikul1023.HoneyCrypt.desktop" \
    "$APPDIR/usr/share/applications/io.github.adikul1023.HoneyCrypt.desktop"
install -Dm644 "$SCRIPT_DIR/io.github.adikul1023.HoneyCrypt.metainfo.xml" \
    "$APPDIR/usr/share/metainfo/io.github.adikul1023.HoneyCrypt.metainfo.xml"
install -Dm644 "$SCRIPT_DIR/io.github.adikul1023.HoneyCrypt.svg" \
    "$APPDIR/io.github.adikul1023.HoneyCrypt.svg"
install -Dm644 "$SCRIPT_DIR/io.github.adikul1023.HoneyCrypt.svg" \
    "$APPDIR/usr/share/icons/hicolor/scalable/apps/io.github.adikul1023.HoneyCrypt.svg"

cat > "$APPDIR/AppRun" << 'EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "$0")")"
export PATH="$HERE/usr/bin:$PATH"
if [ "$#" -gt 0 ]; then
    case "$1" in
        --cli|cli)
            shift
            exec "$HERE/usr/bin/honeycrypt-rs" "$@"
            ;;
        --help|-h|--encrypt|--decrypt)
            exec "$HERE/usr/bin/honeycrypt-rs" "$@"
            ;;
    esac
fi
exec "$HERE/usr/bin/honeycrypt-gui" "$@"
EOF
chmod +x "$APPDIR/AppRun"

echo "[3/4] Checking appimagetool..."
APPIMAGETOOL="${APPIMAGETOOL:-}"
if [ -z "$APPIMAGETOOL" ]; then
    if command -v appimagetool >/dev/null 2>&1; then
        APPIMAGETOOL="$(command -v appimagetool)"
    else
        APPIMAGETOOL="$OUT_DIR/appimagetool-$ARCH.AppImage"
        if [ ! -x "$APPIMAGETOOL" ]; then
            curl -fsSL \
                "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-$ARCH.AppImage" \
                -o "$APPIMAGETOOL"
            chmod +x "$APPIMAGETOOL"
        fi
    fi
fi

echo "[4/4] Packaging AppImage..."
OUT_IMAGE="$OUT_DIR/HoneyCrypt-v${VERSION}-${ARCH}.AppImage"
ARCH="$ARCH" APPIMAGE_EXTRACT_AND_RUN=1 "$APPIMAGETOOL" "$APPDIR" "$OUT_IMAGE"
echo "[OK] AppImage created -> $OUT_IMAGE"
