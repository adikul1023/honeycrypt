# 🔒 HoneyCrypt v1.2

**Zero-Leak Plausible Deniability Vault (`v0x04`)** — Native Rust Desktop GUI & CLI + Cross-Platform Python Engine

HoneyCrypt stores multiple independent encrypted payloads (real files/folders, decoy vaults, and an optional hidden self-destruct slot) inside a single uniform random container with **zero plaintext markers**. Depending on which password (and optional 2FA keyfile) is entered, only that corresponding slot decrypts.

---

## ⚡ Run Without Installation (Terminal One-Liner — Linux / macOS / WSL)

If you just want to run HoneyCrypt in your terminal without installing anything globally, this command creates an isolated virtual environment in `~/.cache/honeycrypt-runner/.venv` (installing `argon2-cffi` and `pycryptodome` if missing) and runs `stable1.2.py` right in the terminal:

```bash
curl -fsSL https://raw.githubusercontent.com/adikul1023/honeycrypt/main/run.sh | bash
```

Pass CLI arguments directly if preferred:

```bash
# Encrypt real + decoy file/folder
curl -fsSL https://raw.githubusercontent.com/adikul1023/honeycrypt/main/run.sh | bash -s -- --encrypt secret.pdf decoy.txt

# Decrypt a vault or carrier container
curl -fsSL https://raw.githubusercontent.com/adikul1023/honeycrypt/main/run.sh | bash -s -- --decrypt secret.pdf.hcrypt
```

> Works even on headless servers or Linux systems without `python3-tk` installed — `stable1.2.py` automatically falls back to an interactive terminal menu when no GUI display or Tkinter is available.

---

## 📥 Installation & Pre-Built Releases (Rust Native Binaries)

Download the latest release assets from [GitHub Releases](https://github.com/adikul1023/honeycrypt/releases):

### Windows (`x86_64`)
- **Desktop GUI**: Download `honeycrypt-gui.exe` (or `honeycrypt-gui-windows-x86_64.exe`) and double-click to launch — standalone executable, zero runtime dependencies.
- **CLI**: Download `honeycrypt-rs.exe` (or `honeycrypt-rs-windows-x86_64.exe`):
  ```powershell
  .\honeycrypt-rs.exe --help
  ```

### Linux (`x86_64`)

**Option 1 — AppImage (Portable):**
```bash
chmod +x HoneyCrypt-v1.2.0-x86_64.AppImage
./HoneyCrypt-v1.2.0-x86_64.AppImage            # Launches GUI
./HoneyCrypt-v1.2.0-x86_64.AppImage --help     # Runs CLI (honeycrypt-rs)
```

**Option 2 — Self-Contained Flatpak Bundle:**
```bash
flatpak install --user --bundle HoneyCrypt-v1.2.0-x86_64.flatpak
flatpak run io.github.adikul1023.HoneyCrypt
```

---

## 🛠️ Build From Source

### Rust (Windows / Linux / macOS)

Requires Rust (`stable` toolchain). On Linux desktops, install `libgl1-mesa-dev`, `libxkbcommon-dev`, and `libwayland-dev` (for `egui`/`eframe`).

```bash
cd rust
cargo test --release
cargo build --release
```

Compiled binaries:
- GUI: `rust/target/release/honeycrypt-gui` (`.exe` on Windows)
- CLI: `rust/target/release/honeycrypt-rs` (`.exe` on Windows)

#### Package Linux AppImage or Flatpak Locally

```bash
# AppImage -> rust/packaging/linux/out/HoneyCrypt-v1.2-x86_64.AppImage
./rust/packaging/linux/build-appimage.sh

# Self-contained Flatpak bundle -> rust/packaging/linux/out/HoneyCrypt-v1.2-x86_64.flatpak
./rust/packaging/linux/build-flatpak.sh
```

### Python (`stable1.2.py`)

Requires Python 3.8+ and:
- `argon2-cffi`
- `pycryptodome`
- `tkinter` (optional — only needed for the Python Tk GUI; CLI and interactive terminal mode work without it)

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .\.venv\Scripts\Activate.ps1
pip install argon2-cffi pycryptodome

python stable1.2.py               # GUI (or interactive terminal fallback if headless)
python stable1.2.py --terminal    # Force interactive terminal mode
python stable1.2.py --help        # CLI usage
```

---

## 🎯 CLI Usage (`honeycrypt-rs` or `stable1.2.py`)

```bash
# Standard Mode (1 real input + 2 CSPRNG decoy passwords)
honeycrypt-rs --encrypt secret.pdf decoy.txt
honeycrypt-rs --encrypt secret_folder decoy_folder --keyfile my2fa.key --padding 10

# Append encrypted container after a benign carrier file
honeycrypt-rs --encrypt secret.pdf decoy.txt --carrier photo.png -o photo_vault.png

# Decrypt (works identically for .hcrypt, folder vaults, and carrier files)
honeycrypt-rs --decrypt secret.pdf.hcrypt
honeycrypt-rs --decrypt photo_vault.png --keyfile my2fa.key
```

---

## 🏗️ Format & Architecture (`v0x04` Zero-Leak Vault)

Every `v0x04` container is byte-for-byte indistinguishable from random data without a matching credential:

- **Fixed 1,888-byte Header**:
  - `32 bytes` container salt
  - `8 × 232 bytes` encrypted slot records in shuffled positions (unused slots filled with CSPRNG bytes)
  - Constant-count probing derives Argon2id once (`time_cost=3`, `memory_cost=65536` / 64 MiB, `parallelism=4`) and checks all 8 slots on every unlock attempt
- **Encrypted Slots & Payloads**:
  - HKDF-SHA256 domain-separated header/payload keys + chunked AES-256-GCM (`64 KiB` chunks, 12-byte nonce, 16-byte tag, chunk-index AAD)
  - Random padding gaps interleaved around shuffled payloads
  - Safe folder TAR archiving with path-traversal, duplicate, conflict, symlink, and atomic staging protection
  - Optional zlib compression applied only when beneficial, with bounded decompression checks
- **2FA Keyfile Binding**:
  - Distinct domain-separated encoding separating no-keyfile vs zero-byte keyfiles (empty keyfiles rejected on encrypt)
  - Standard mode binds the same `real_keyfile_path` to both auto-generated decoy slots so decoys cannot be distinguished or unlocked without the 2FA file
- **Appended Carrier Mode (368-byte encrypted footer)**:
  - Preserves carrier bytes and appends the `v0x04` container + encrypted 8-slot offset table with zero plaintext signatures
- **Cross-Platform Interoperability**:
  - Containers created on Windows, Linux, or macOS (and between Rust and Python `stable1.2.py`) share the identical `v0x04` format.

---

## 🛡️ Security Scope & Known Limitations

Review [SECURITY-REVIEW.md](./SECURITY-REVIEW.md) and [SECURITY_AUDIT.md](./SECURITY_AUDIT.md) for the full source audit. Important limitations to keep in mind:

- **Carrier Mode is Appended, Not Format-Aware Steganography**: Comparing a carrier output against an original copy of that carrier file reveals the appended length/bytes (though not which password is real).
- **Best-Effort Overwrite-and-Unlink**: Source wiping and self-destruct perform 1 random pass + 1 zero pass, flush/sync, random rename, and unlink. Software overwrites **cannot** guarantee physical erasure across SSD/NVMe wear-leveling, TRIM, copy-on-write filesystems, filesystem journals, VSS/snapshots, backups, or OS-cached artifacts.
- **No Absolute Coercion Guarantee**: Software cannot prevent physical coercion or OS forensic artifacts outside the container (hibernation, pagefile, search indexing, shell history, etc.). Always pair with full-disk encryption (BitLocker / LUKS / FileVault).

---

## 📦 Repository Structure

```
honeycrypt/
├── rust/
│   ├── Cargo.toml                  # Rust workspace manifest
│   ├── honeycrypt-core/            # Shared v0x04 crypto, archive, compression & service engine
│   ├── honeycrypt-cli/             # Native Rust CLI (honeycrypt-rs)
│   ├── honeycrypt-gui/             # Translucent desktop GUI (honeycrypt-gui)
│   └── packaging/linux/            # Desktop entry, AppStream, SVG icon, AppImage & Flatpak scripts
├── .github/workflows/release.yml   # Multi-platform Windows / AppImage / Flatpak release CI
├── stable1.2.py                    # Cross-platform Python v0x04 GUI + CLI + terminal fallback
├── run.sh                          # Zero-install curl terminal launcher (Linux/macOS/WSL)
├── test_fix1_1.py                  # Python v0x04 regression test suite
├── SECURITY-REVIEW.md              # Security audit summary
├── SECURITY_AUDIT.md               # Detailed source security audit
├── README.md
└── LICENSE
```

---

## 📜 License & Disclaimer

Licensed under the MIT License — see [LICENSE](./LICENSE). Provided for legitimate privacy and educational use; users are responsible for compliance with applicable laws.
