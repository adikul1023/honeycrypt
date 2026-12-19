#!/usr/bin/env bash
# Zero-install HoneyCrypt v1.2 runner for Linux / macOS / WSL
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/adikul1023/honeycrypt/main/run.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/adikul1023/honeycrypt/main/run.sh | bash -s -- --help

set -euo pipefail

PINNED_COMMIT="9e7ce733182b7481d270e0736e3bc57858dccddf"
PINNED_SHA256="e03b29b23713db61cf7f09f953463c463ccc13e26a7fa70125b1349adfbfe0b7"
REPO_RAW_URL="${HONEYCRYPT_RAW_URL:-https://raw.githubusercontent.com/adikul1023/honeycrypt/${PINNED_COMMIT}/stable1.2.py}"
EXPECTED_SHA256="${HONEYCRYPT_SHA256:-$PINNED_SHA256}"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/honeycrypt-runner"
VENV_DIR="$CACHE_DIR/.venv"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"

pick_python() {
    for candidate in python3 python; do
        if command -v "$candidate" >/dev/null 2>&1; then
            if "$candidate" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)" 2>/dev/null; then
                echo "$candidate"
                return 0
            fi
        fi
    done
    return 1
}

PYTHON_BIN="$(pick_python || true)"
if [ -z "$PYTHON_BIN" ]; then
    echo "Error: Python 3.8+ is required but was not found on PATH." >&2
    exit 1
fi

mkdir -p "$CACHE_DIR"

# Create isolated venv if not already present
if [ ! -x "$VENV_DIR/bin/python" ]; then
    echo "[HoneyCrypt] Creating isolated virtual environment in $VENV_DIR ..."
    if ! "$PYTHON_BIN" -m venv "$VENV_DIR" >/dev/null 2>&1; then
        rm -rf "$VENV_DIR"
        if command -v virtualenv >/dev/null 2>&1; then
            virtualenv -p "$PYTHON_BIN" "$VENV_DIR" >/dev/null
        else
            echo "[HoneyCrypt] python3-venv missing; trying pip user install fallback..." >&2
            "$PYTHON_BIN" -m pip install --user --quiet --upgrade argon2-cffi pycryptodome
            VENV_PY="$PYTHON_BIN"
        fi
    fi
fi

VENV_PY="${VENV_PY:-$VENV_DIR/bin/python}"

# Install crypto dependencies only if missing
if ! "$VENV_PY" -c "import argon2; from Crypto.Cipher import AES" 2>/dev/null; then
    echo "[HoneyCrypt] Installing cryptographic dependencies (argon2-cffi, pycryptodome)..."
    "$VENV_PY" -m pip install --quiet --upgrade pip >/dev/null 2>&1 || true
    "$VENV_PY" -m pip install --quiet argon2-cffi pycryptodome
fi

# Locate local stable1.2.py or fetch latest into runner cache
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/stable1.2.py" ]; then
    APP_FILE="$SCRIPT_DIR/stable1.2.py"
else
    APP_FILE="$CACHE_DIR/stable1.2.py"
    DOWNLOAD_TMP="$(mktemp "$CACHE_DIR/.stable1.2.py.XXXXXX")"
    trap 'rm -f "$DOWNLOAD_TMP"' EXIT
    echo "[HoneyCrypt] Fetching stable1.2.py..."
    curl -fsSL "$REPO_RAW_URL" -o "$DOWNLOAD_TMP"
    "$PYTHON_BIN" -c 'import hashlib,sys; actual=hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest(); expected=sys.argv[2].lower(); print("[HoneyCrypt] Download SHA-256 mismatch.", file=sys.stderr) if actual != expected else None; sys.exit(actual != expected)' "$DOWNLOAD_TMP" "$EXPECTED_SHA256"
    mv -f "$DOWNLOAD_TMP" "$APP_FILE"
    trap - EXIT
fi

# Default to interactive terminal mode when no args are given via curl runner
if [ "$#" -eq 0 ]; then
    set -- --terminal
fi

# Reconnect stdin to /dev/tty if script itself was piped (`curl ... | bash`)
if [ ! -t 0 ] && [ -r /dev/tty ]; then
    exec "$VENV_PY" "$APP_FILE" "$@" </dev/tty
else
    exec "$VENV_PY" "$APP_FILE" "$@"
fi
