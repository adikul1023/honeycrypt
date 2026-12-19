#!/usr/bin/env python3
"""
HoneyCrypt v1.1 (fix1.1.py)
Plausible Deniability Encryption — v0x04 Zero-Leak Vault

Upgrades over v1.0 (stable1.0.py):
1. v0x04 Zero-Leak Container Format (strictly v0x04-only; legacy v0x03 removed for security):
   - Indistinguishable from uniform random bytes (no plaintext version, slot count,
     lengths, extensions, padding trailer, or self-destruct hash/flag).
   - Fixed 8-slot encrypted header table in shuffled order; empty slots filled with CSPRNG bytes.
   - Self-destruct trigger is stored inside an indistinguishable encrypted slot.
2. Constant-Count Slot Probing:
   - Single Argon2id master key derivation per unlock attempt + HKDF per-slot subkeys,
     checking all 8 slots regardless of match to eliminate slot-position timing leaks.
   - Core decryptor never leaks an internal `is_real` distinction.
3. Streaming AEAD + Folder Vaults + Keyfiles:
   - Chunked AES-256-GCM (12-byte nonce, chunk-index AAD) for O(1)-RAM large-file support.
   - Folder/directory vault support via safe TAR archiving (path-traversal, duplicate,
     conflict, symlink, and atomic-staging protected).
   - Optional USB/file Keyfile combined with password via domain-separated SHA-256.
4. CSPRNG Passwords & Honest Secure Wipe:
   - Uses `secrets` + expanded EFF-style wordlist for decoy password generation.
   - Uses realistic random + zero pass + fsync + random rename before unlink (with SSD note).
5. Optional Carrier Disguise Mode:
   - Appends the v0x04 container to a benign carrier file (PNG/JPG/MP4/PDF/etc.) with an
     encrypted, salt-keyed 368-byte footer table and zero plaintext signatures.
"""

import argparse
import getpass
import hashlib
import io
import os
import re
import secrets
import shutil
import struct
import sys
import tarfile
import tempfile
import threading
try:
    import tkinter as tk
    from tkinter import filedialog
    HAS_TK = True
except Exception:
    tk = None
    filedialog = None
    HAS_TK = False

_TkFrame = tk.Frame if HAS_TK else object
_TkCanvas = tk.Canvas if HAS_TK else object
_TkLabel = tk.Label if HAS_TK else object
_TkToplevel = tk.Toplevel if HAS_TK else object
import zlib

try:
    from argon2 import low_level
    from Crypto.Cipher import AES
    from Crypto.Hash import SHA256
    from Crypto.Protocol.KDF import HKDF
except ImportError as exc:
    print(
        f"Missing required cryptographic dependency ({exc}).\n"
        "Install with: pip install argon2-cffi pycryptodome\n"
        "Or run via:   ./run.sh",
        file=sys.stderr,
    )
    sys.exit(1)


# ═══════════════════════════════════════════════════════════════════════
# V0X04 FORMAT CONSTANTS
# ═══════════════════════════════════════════════════════════════════════

V4_MAX_SLOTS = 8
V4_SALT_LEN = 32
V4_NONCE_LEN = 12
V4_TAG_LEN = 16
V4_MAX_NAME_LEN = 128

# Slot plaintext struct:
# magic(4s) | slot_type(B) | payload_flags(B) | payload_key(32s) |
# payload_offset(Q) | payload_cipher_len(Q) | stored_stream_len(Q) |
# chunk_size(I) | original_plain_len(Q) | name_len(H) | name_bytes(128s)
V4_SLOT_STRUCT = struct.Struct(">4sBB32sQQQIQH128s")
V4_SLOT_PLAIN_LEN = V4_SLOT_STRUCT.size  # 204 bytes
V4_SLOT_ENC_LEN = V4_NONCE_LEN + V4_SLOT_PLAIN_LEN + V4_TAG_LEN  # 232 bytes
V4_HEADER_LEN = V4_SALT_LEN + (V4_MAX_SLOTS * V4_SLOT_ENC_LEN)  # 1888 bytes
V4_MAX_PLAIN_BYTES = 16 * 1024 * 1024 * 1024  # 16 GiB absolute ceiling
V4_DEFAULT_MAX_STREAM_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB default per-slot stream cap
V4_MAX_INMEM_BYTES = 256 * 1024 * 1024  # 256 MiB cap when output_resolver is None

V4_SLOT_MAGIC = b"HC4S"
V4_SLOT_TYPE_PAYLOAD = 0x01
V4_SLOT_TYPE_SELFDESTRUCT = 0x02

V4_FLAG_COMPRESSED = 0x01
V4_FLAG_ARCHIVE = 0x02

V4_DEFAULT_CHUNK_SIZE = 65536  # 64 KiB
V4_CHUNK_AAD_STRUCT = struct.Struct(">11sQB")  # b"HCRYPT4-CHK" + chunk_idx + is_last

# Carrier footer: [12B nonce][16B ct (offset:Q + magic:8s)][16B tag][16B footer_salt] = 60 bytes
V4_CARRIER_PLAIN_STRUCT = struct.Struct(">Q8s")
V4_CARRIER_MAGIC = b"HC4CARR!"
V4_CARRIER_ENC_LEN = V4_NONCE_LEN + V4_CARRIER_PLAIN_STRUCT.size + V4_TAG_LEN  # 44 bytes
V4_CARRIER_SALT_LEN = 16
V4_CARRIER_FOOTER_LEN = V4_CARRIER_ENC_LEN + V4_CARRIER_SALT_LEN  # 60 bytes

# Argon2id parameters (consistent across v0x03 and v0x04)
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536  # 64 MiB
ARGON2_PARALLELISM = 4


# ═══════════════════════════════════════════════════════════════════════
# THEME CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════

class Theme:
    """Centralized theme configuration with glassmorphism-inspired values"""

    BG_PRIMARY = "#0a0e27"
    BG_SECONDARY = "#14213d"
    BG_SURFACE = "#1a2238"
    BG_ELEVATED = "#1e2749"
    BG_HOVER = "#252f51"

    ACCENT_PRIMARY = "#3d5a80"
    ACCENT_SECONDARY = "#4a6fa5"
    ACCENT_HOVER = "#5d7fb8"

    TEXT_PRIMARY = "#e8eaed"
    TEXT_SECONDARY = "#9aa0a6"
    TEXT_DISABLED = "#5f6368"

    BORDER_DEFAULT = "#2c3e50"
    BORDER_FOCUS = "#4a6fa5"
    BORDER_ERROR = "#e63946"

    SUCCESS = "#06d6a0"
    WARNING = "#ffd166"
    ERROR = "#e63946"

    SPACE_XS = 4
    SPACE_SM = 8
    SPACE_MD = 16
    SPACE_LG = 24
    SPACE_XL = 32
    SPACE_XXL = 48

    RADIUS_SM = 8
    RADIUS_MD = 12
    RADIUS_LG = 16
    RADIUS_FULL = 9999

    FONT_FAMILY = "Segoe UI"
    FONT_H1 = ("Segoe UI", 28, "bold")
    FONT_H2 = ("Segoe UI", 20, "bold")
    FONT_H3 = ("Segoe UI", 16, "bold")
    FONT_BODY = ("Segoe UI", 10)
    FONT_BODY_LARGE = ("Segoe UI", 11)
    FONT_CAPTION = ("Segoe UI", 9)
    FONT_BUTTON = ("Segoe UI", 10, "bold")

    ANIM_DURATION_FAST = 150
    ANIM_DURATION_NORMAL = 250
    ANIM_DURATION_SLOW = 400

    @staticmethod
    def hex_to_rgb(hex_color):
        hex_color = hex_color.lstrip('#')
        return tuple(int(hex_color[i:i + 2], 16) for i in (0, 2, 4))

    @staticmethod
    def rgb_to_hex(rgb):
        return '#{:02x}{:02x}{:02x}'.format(int(rgb[0]), int(rgb[1]), int(rgb[2]))

    @staticmethod
    def interpolate_color(color1, color2, factor):
        rgb1 = Theme.hex_to_rgb(color1)
        rgb2 = Theme.hex_to_rgb(color2)
        rgb = tuple(rgb1[i] + (rgb2[i] - rgb1[i]) * factor for i in range(3))
        return Theme.rgb_to_hex(rgb)


# ═══════════════════════════════════════════════════════════════════════
# ANIMATION UTILITIES & STYLED UI COMPONENTS
# ═══════════════════════════════════════════════════════════════════════

class AnimationController:
    """Manages smooth animations for widgets"""

    @staticmethod
    def animate_color(widget, property_name, start_color, end_color, duration=Theme.ANIM_DURATION_FAST):
        steps = 10
        delay = max(1, duration // steps)

        def animate(step=0):
            if step <= steps:
                factor = step / steps
                current_color = Theme.interpolate_color(start_color, end_color, factor)
                try:
                    widget.configure(**{property_name: current_color})
                except Exception:
                    pass
                if step < steps:
                    widget.after(delay, lambda: animate(step + 1))

        animate()


class StyledFrame(_TkFrame):
    """Custom styled frame with optional border and elevation"""

    def __init__(self, parent, elevated=False, border=True, **kwargs):
        bg_color = Theme.BG_ELEVATED if elevated else Theme.BG_SURFACE
        super().__init__(
            parent,
            bg=bg_color,
            highlightbackground=Theme.BORDER_DEFAULT if border else bg_color,
            highlightthickness=1 if border else 0,
            **kwargs
        )


class StyledButton(_TkCanvas):
    """Custom canvas-based button with hover animations and rounded corners"""

    def __init__(self, parent, text="", command=None, variant="primary", width=120, height=40, **kwargs):
        bg_parent = parent.cget("bg") if hasattr(parent, "cget") else Theme.BG_PRIMARY
        super().__init__(parent, width=width, height=height, bg=bg_parent, highlightthickness=0, **kwargs)

        self.text = text
        self.command = command
        self.variant = variant
        self.width = width
        self.height = height
        self.is_hovered = False
        self.is_disabled = False

        self.colors = {
            "primary": (Theme.ACCENT_PRIMARY, Theme.ACCENT_HOVER, Theme.TEXT_PRIMARY),
            "secondary": (Theme.BG_ELEVATED, Theme.BG_HOVER, Theme.TEXT_PRIMARY),
            "success": (Theme.SUCCESS, "#08e8b0", "#0a0e27"),
            "danger": (Theme.ERROR, "#ff4d5a", Theme.TEXT_PRIMARY)
        }

        self.draw()
        self.bind("<Enter>", self.on_enter)
        self.bind("<Leave>", self.on_leave)
        self.bind("<Button-1>", self.on_click)

    def draw(self):
        self.delete("all")
        bg, hover_bg, fg = self.colors.get(self.variant, self.colors["primary"])
        fill_color = hover_bg if self.is_hovered else bg
        if self.is_disabled:
            fill_color = Theme.BG_SURFACE
            fg = Theme.TEXT_DISABLED

        r = Theme.RADIUS_SM
        w, h = self.width, self.height

        self.create_arc(0, 0, r * 2, r * 2, start=90, extent=90, fill=fill_color, outline="")
        self.create_arc(w - r * 2, 0, w, r * 2, start=0, extent=90, fill=fill_color, outline="")
        self.create_arc(0, h - r * 2, r * 2, h, start=180, extent=90, fill=fill_color, outline="")
        self.create_arc(w - r * 2, h - r * 2, w, h, start=270, extent=90, fill=fill_color, outline="")
        self.create_rectangle(r, 0, w - r, h, fill=fill_color, outline="")
        self.create_rectangle(0, r, w, h - r, fill=fill_color, outline="")

        self.create_text(w / 2, h / 2, text=self.text, fill=fg, font=Theme.FONT_BUTTON)

    def on_enter(self, event):
        if not self.is_disabled:
            self.is_hovered = True
            self.configure(cursor="hand2")
            self.draw()

    def on_leave(self, event):
        self.is_hovered = False
        self.configure(cursor="")
        self.draw()

    def on_click(self, event):
        if not self.is_disabled and self.command:
            self.command()

    def set_text(self, text):
        self.text = text
        self.draw()

    def set_disabled(self, disabled):
        self.is_disabled = disabled
        self.draw()


class StyledEntry(_TkFrame):
    """Custom styled entry with focus ring and placeholder support"""

    def __init__(self, parent, placeholder="", show=None, width=30, **kwargs):
        super().__init__(parent, bg=Theme.BG_SURFACE)

        self.placeholder = placeholder
        self.show_char = show
        self.has_placeholder = False

        self.border_frame = tk.Frame(self, bg=Theme.BORDER_DEFAULT, padx=2, pady=2)
        self.border_frame.pack(fill=tk.BOTH, expand=True)

        self.entry = tk.Entry(
            self.border_frame,
            bg=Theme.BG_ELEVATED,
            fg=Theme.TEXT_PRIMARY,
            insertbackground=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            font=Theme.FONT_BODY,
            width=width,
            **kwargs
        )
        self.entry.pack(fill=tk.BOTH, expand=True, padx=Theme.SPACE_SM, pady=Theme.SPACE_SM)

        if placeholder:
            self.set_placeholder()

        self.entry.bind("<FocusIn>", self.on_focus_in)
        self.entry.bind("<FocusOut>", self.on_focus_out)

    def set_placeholder(self):
        if not self.entry.get():
            self.has_placeholder = True
            self.entry.configure(show="")
            self.entry.insert(0, self.placeholder)
            self.entry.configure(fg=Theme.TEXT_SECONDARY)

    def clear_placeholder(self):
        if self.has_placeholder:
            self.entry.delete(0, tk.END)
            self.entry.configure(fg=Theme.TEXT_PRIMARY)
            if self.show_char:
                self.entry.configure(show=self.show_char)
            self.has_placeholder = False

    def on_focus_in(self, event):
        self.clear_placeholder()
        self.border_frame.configure(bg=Theme.BORDER_FOCUS)

    def on_focus_out(self, event):
        self.border_frame.configure(bg=Theme.BORDER_DEFAULT)
        if self.placeholder and not self.entry.get():
            self.set_placeholder()

    def get(self):
        if self.has_placeholder:
            return ""
        return self.entry.get()

    def set(self, value):
        self.clear_placeholder()
        self.entry.delete(0, tk.END)
        self.entry.insert(0, value)

    def bind(self, sequence=None, func=None, add=None):
        return self.entry.bind(sequence, func, add)


class StyledLabel(_TkLabel):
    """Custom styled label with typography variants"""

    def __init__(self, parent, text="", variant="body", **kwargs):
        fonts = {
            "h1": Theme.FONT_H1,
            "h2": Theme.FONT_H2,
            "h3": Theme.FONT_H3,
            "body": Theme.FONT_BODY,
            "body_large": Theme.FONT_BODY_LARGE,
            "caption": Theme.FONT_CAPTION
        }
        fg_color = Theme.TEXT_SECONDARY if variant == "caption" else Theme.TEXT_PRIMARY
        bg_parent = parent.cget("bg") if hasattr(parent, "cget") else Theme.BG_PRIMARY

        super().__init__(
            parent,
            text=text,
            font=fonts.get(variant, Theme.FONT_BODY),
            fg=fg_color,
            bg=bg_parent,
            **kwargs
        )


class StyledCard(StyledFrame):
    """Elevated card container with header and content"""

    def __init__(self, parent, title="", **kwargs):
        super().__init__(parent, elevated=True, **kwargs)

        if title:
            header = tk.Frame(self, bg=Theme.BG_ELEVATED)
            header.pack(fill=tk.X, padx=Theme.SPACE_MD, pady=(Theme.SPACE_MD, Theme.SPACE_SM))
            title_label = StyledLabel(header, text=title, variant="h3")
            title_label.configure(bg=Theme.BG_ELEVATED)
            title_label.pack(side=tk.LEFT)

        self.content = tk.Frame(self, bg=Theme.BG_ELEVATED)
        self.content.pack(fill=tk.BOTH, expand=True, padx=Theme.SPACE_MD, pady=(0, Theme.SPACE_MD))


class StyledProgressBar(_TkCanvas):
    """Custom animated progress bar"""

    def __init__(self, parent, width=400, height=6, **kwargs):
        super().__init__(parent, width=width, height=height, bg=Theme.BG_SURFACE, highlightthickness=0, **kwargs)
        self.width = width
        self.height = height
        self.progress = 0
        self.draw()

    def draw(self):
        self.delete("all")
        w = max(self.winfo_width(), self.width)
        self.create_rectangle(0, 0, w, self.height, fill=Theme.BG_SURFACE, outline="")
        if self.progress > 0:
            fill_width = (self.progress / 100) * w
            self.create_rectangle(0, 0, fill_width, self.height, fill=Theme.SUCCESS, outline="")

    def set_progress(self, value):
        self.progress = max(0, min(100, value))
        self.draw()


class StyledModal(_TkToplevel):
    """Custom modal dialog matching dark theme"""

    def __init__(self, parent, title="", message="", icon="ℹ", buttons=None):
        super().__init__(parent)
        self.result = None

        self.title(title)
        self.configure(bg=Theme.BG_PRIMARY)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        main_frame = StyledFrame(self, elevated=True)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=Theme.SPACE_MD, pady=Theme.SPACE_MD)

        header_frame = tk.Frame(main_frame, bg=Theme.BG_ELEVATED)
        header_frame.pack(fill=tk.X, padx=Theme.SPACE_LG, pady=(Theme.SPACE_LG, Theme.SPACE_MD))

        icon_label = StyledLabel(header_frame, text=icon, variant="h2")
        icon_label.configure(bg=Theme.BG_ELEVATED)
        icon_label.pack(side=tk.LEFT, padx=(0, Theme.SPACE_SM))

        title_label = StyledLabel(header_frame, text=title, variant="h3")
        title_label.configure(bg=Theme.BG_ELEVATED)
        title_label.pack(side=tk.LEFT)

        msg_label = StyledLabel(main_frame, text=message, variant="body")
        msg_label.configure(bg=Theme.BG_ELEVATED, wraplength=440, justify=tk.LEFT)
        msg_label.pack(fill=tk.BOTH, expand=True, padx=Theme.SPACE_LG, pady=(0, Theme.SPACE_LG))

        btn_frame = tk.Frame(main_frame, bg=Theme.BG_ELEVATED)
        btn_frame.pack(fill=tk.X, padx=Theme.SPACE_LG, pady=(0, Theme.SPACE_LG))

        if not buttons:
            buttons = [("OK", self.ok, "primary")]

        for btn_text, btn_cmd, btn_variant in buttons:
            btn = StyledButton(
                btn_frame,
                text=btn_text,
                command=btn_cmd,
                variant=btn_variant,
                width=100,
                height=36
            )
            btn.pack(side=tk.RIGHT, padx=(Theme.SPACE_SM, 0))

        self.update_idletasks()
        x = parent.winfo_x() + (parent.winfo_width() // 2) - (self.winfo_width() // 2)
        y = parent.winfo_y() + (parent.winfo_height() // 2) - (self.winfo_height() // 2)
        self.geometry(f"+{x}+{y}")

    def ok(self):
        self.result = True
        self.destroy()

    def cancel(self):
        self.result = False
        self.destroy()


class FileSelector(_TkFrame):
    """Reusable file/folder selector component"""

    def __init__(self, parent, label="Select File", allow_folder=False, allow_clear=False, on_select=None, **kwargs):
        super().__init__(parent, bg=Theme.BG_SURFACE, **kwargs)

        self.file_path = None
        self.on_select = on_select
        self.allow_folder = allow_folder
        self.allow_clear = allow_clear

        label_widget = StyledLabel(self, text=label, variant="caption")
        label_widget.configure(bg=Theme.BG_SURFACE)
        label_widget.pack(anchor=tk.W, pady=(0, Theme.SPACE_XS))

        file_frame = tk.Frame(self, bg=Theme.BG_SURFACE)
        file_frame.pack(fill=tk.X)

        self.file_label = StyledLabel(file_frame, text="None selected", variant="body")
        self.file_label.configure(
            bg=Theme.BG_ELEVATED,
            anchor=tk.W,
            padx=Theme.SPACE_SM,
            pady=Theme.SPACE_SM
        )
        self.file_label.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.browse_btn = StyledButton(
            file_frame,
            text="File..." if allow_folder else "Browse",
            command=self.browse_file,
            variant="secondary",
            width=88 if allow_folder else 100,
            height=36
        )
        self.browse_btn.pack(side=tk.LEFT, padx=(Theme.SPACE_SM, 0))

        if allow_folder:
            self.folder_btn = StyledButton(
                file_frame,
                text="Folder...",
                command=self.browse_folder,
                variant="secondary",
                width=88,
                height=36
            )
            self.folder_btn.pack(side=tk.LEFT, padx=(Theme.SPACE_XS, 0))

        if allow_clear:
            self.clear_btn = StyledButton(
                file_frame,
                text="Clear",
                command=self.clear,
                variant="secondary",
                width=64,
                height=36
            )
            self.clear_btn.pack(side=tk.LEFT, padx=(Theme.SPACE_XS, 0))

    def _set_selected(self, path):
        if path:
            self.file_path = path
            is_dir = os.path.isdir(path)
            name = os.path.basename(os.path.normpath(path))
            prefix = "[Folder] " if is_dir else ""
            display = f"{prefix}{name}"
            if len(display) > 48:
                display = display[:45] + "..."
            self.file_label.configure(text=display)
            if self.on_select:
                self.on_select(path)

    def browse_file(self):
        file_path = filedialog.askopenfilename()
        self._set_selected(file_path)

    def browse_folder(self):
        folder_path = filedialog.askdirectory()
        self._set_selected(folder_path)

    def clear(self):
        self.file_path = None
        self.file_label.configure(text="None selected")
        if self.on_select:
            self.on_select(None)

    def get_path(self):
        return self.file_path


class PasswordField(_TkFrame):
    """Reusable password field with confirmation and strength meter"""

    def __init__(self, parent, show_confirm=True, label="Password", **kwargs):
        super().__init__(parent, bg=Theme.BG_SURFACE, **kwargs)

        self.show_confirm = show_confirm
        self.password_visible = False

        pwd_label = StyledLabel(self, text=label, variant="caption")
        pwd_label.configure(bg=Theme.BG_SURFACE)
        pwd_label.pack(anchor=tk.W, pady=(0, Theme.SPACE_XS))

        pwd_frame = tk.Frame(self, bg=Theme.BG_SURFACE)
        pwd_frame.pack(fill=tk.X, pady=(0, Theme.SPACE_XS))

        self.password_entry = StyledEntry(pwd_frame, show="●", width=40)
        self.password_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, Theme.SPACE_XS))

        self.toggle_btn = StyledButton(
            pwd_frame,
            text="👁",
            command=self.toggle_visibility,
            variant="secondary",
            width=40,
            height=32
        )
        self.toggle_btn.pack(side=tk.LEFT)

        self.password_entry.bind("<KeyRelease>", self.update_strength_meter)

        strength_frame = tk.Frame(self, bg=Theme.BG_SURFACE)
        strength_frame.pack(fill=tk.X, pady=(0, Theme.SPACE_SM))

        self.strength_canvas = tk.Canvas(strength_frame, height=6, bg=Theme.BG_ELEVATED, highlightthickness=0)
        self.strength_canvas.pack(fill=tk.X, pady=(0, Theme.SPACE_XS))

        self.strength_label = StyledLabel(strength_frame, text="", variant="caption")
        self.strength_label.configure(bg=Theme.BG_SURFACE, fg=Theme.TEXT_SECONDARY)
        self.strength_label.pack(anchor=tk.W)

        if show_confirm:
            confirm_label = StyledLabel(self, text="Confirm Password", variant="caption")
            confirm_label.configure(bg=Theme.BG_SURFACE)
            confirm_label.pack(anchor=tk.W, pady=(0, Theme.SPACE_XS))

            confirm_frame = tk.Frame(self, bg=Theme.BG_SURFACE)
            confirm_frame.pack(fill=tk.X)

            self.confirm_entry = StyledEntry(confirm_frame, show="●", width=40)
            self.confirm_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, Theme.SPACE_XS))

            self.confirm_toggle_btn = StyledButton(
                confirm_frame,
                text="👁",
                command=self.toggle_confirm_visibility,
                variant="secondary",
                width=40,
                height=32
            )
            self.confirm_toggle_btn.pack(side=tk.LEFT)

    def toggle_visibility(self):
        self.password_visible = not self.password_visible
        if self.password_visible:
            self.password_entry.entry.configure(show="")
            self.toggle_btn.set_text("🚫")
        else:
            self.password_entry.entry.configure(show="●")
            self.toggle_btn.set_text("👁")

    def toggle_confirm_visibility(self):
        if not hasattr(self, 'confirm_visible'):
            self.confirm_visible = False
        self.confirm_visible = not self.confirm_visible
        if self.confirm_visible:
            self.confirm_entry.entry.configure(show="")
            self.confirm_toggle_btn.set_text("🚫")
        else:
            self.confirm_entry.entry.configure(show="●")
            self.confirm_toggle_btn.set_text("👁")

    def update_strength_meter(self, event=None):
        password = self.password_entry.get()
        if not password:
            self.strength_canvas.delete("all")
            self.strength_label.configure(text="")
            return

        score, label, color = PasswordStrength.calculate_strength(password)
        canvas_width = self.strength_canvas.winfo_width()
        if canvas_width <= 1:
            canvas_width = 400
        bar_width = max(0, (score / 7) * canvas_width)
        self.strength_canvas.delete("all")
        self.strength_canvas.create_rectangle(0, 0, bar_width, 6, fill=color, outline="")
        self.strength_label.configure(text=f"Strength: {label}", fg=color)

    def get_password(self):
        return self.password_entry.get()

    def get_confirm(self):
        return self.confirm_entry.get() if self.show_confirm else self.password_entry.get()

    def validate(self):
        pwd = self.get_password()
        if not pwd:
            return False, "Password cannot be empty"
        if self.show_confirm and pwd != self.get_confirm():
            return False, "Passwords do not match"
        return True, ""


# ═══════════════════════════════════════════════════════════════════════
# CORE CRYPTO ENGINE (v0x04 + Legacy v0x03)
# ═══════════════════════════════════════════════════════════════════════

class CryptoEngine:
    """Core encryption, key derivation, and secure deletion logic."""

    @staticmethod
    def derive_key(password, salt):
        """Derive 256-bit key using Argon2id (shared parameters for v0x03 & v0x04)."""
        secret = password.encode('utf-8') if isinstance(password, str) else password
        return low_level.hash_secret_raw(
            secret=secret,
            salt=salt,
            time_cost=ARGON2_TIME_COST,
            memory_cost=ARGON2_MEMORY_COST,
            parallelism=ARGON2_PARALLELISM,
            hash_len=32,
            type=low_level.Type.ID,
        )

    @staticmethod
    def hash_keyfile(keyfile_path):
        """Stream-hash a keyfile with SHA-256 in constant RAM."""
        if keyfile_path is None or keyfile_path == "":
            return None
        if not os.path.isfile(keyfile_path):
            raise FileNotFoundError(f"Keyfile not found: {keyfile_path}")
        h = hashlib.sha256()
        with open(keyfile_path, 'rb') as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.digest()

    @staticmethod
    def validate_keyfile_for_encrypt(keyfile_path=None, keyfile_bytes=None):
        """Reject empty (0-byte) keyfiles during encryption since they add zero entropy."""
        if keyfile_bytes is not None and len(keyfile_bytes) == 0:
            raise ValueError("Keyfile cannot be empty (0 bytes)")
        if keyfile_path is not None and keyfile_path != "":
            if not os.path.isfile(keyfile_path):
                raise FileNotFoundError(f"Keyfile not found: {keyfile_path}")
            if os.path.getsize(keyfile_path) == 0:
                raise ValueError("Keyfile cannot be empty (0 bytes)")

    @staticmethod
    def combine_secret(password, keyfile_path=None, keyfile_bytes=None):
        """Domain-separated secret combiner for password + optional keyfile."""
        pw_bytes = password.encode('utf-8') if isinstance(password, str) else password
        kf_digest = None
        if keyfile_bytes is not None:
            kf_digest = hashlib.sha256(keyfile_bytes).digest()
        elif keyfile_path is not None and keyfile_path != "":
            kf_digest = CryptoEngine.hash_keyfile(keyfile_path)

        h = hashlib.sha256()
        if kf_digest is not None:
            h.update(b"HCRYPT4-PW+KF\x00")
            h.update(struct.pack(">I", len(pw_bytes)))
            h.update(pw_bytes)
            h.update(kf_digest)
        else:
            h.update(b"HCRYPT4-PW\x00")
            h.update(struct.pack(">I", len(pw_bytes)))
            h.update(pw_bytes)
        return h.digest()

    @staticmethod
    def derive_v4_master_key(password, salt, keyfile_path=None, keyfile_bytes=None):
        """Derive v0x04 master key using Argon2id on combined secret."""
        combined = CryptoEngine.combine_secret(password, keyfile_path=keyfile_path, keyfile_bytes=keyfile_bytes)
        return CryptoEngine.derive_key(combined, salt)

    @staticmethod
    def derive_v4_slot_header_key(master_key, slot_index):
        """Derive per-slot header encryption key via HKDF-SHA256."""
        return HKDF(
            master=master_key,
            key_len=32,
            salt=b"hcrypt-v4-slot-hdr",
            hashmod=SHA256,
            context=b"slot-" + bytes([slot_index]),
        )

    @staticmethod
    def v4_encrypt_gcm(key, plaintext, aad=b""):
        """Standard 12-byte nonce AES-256-GCM encryption (no PKCS#7 padding)."""
        nonce = secrets.token_bytes(V4_NONCE_LEN)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=V4_TAG_LEN)
        if aad:
            cipher.update(aad)
        ct, tag = cipher.encrypt_and_digest(plaintext)
        return nonce + ct + tag

    @staticmethod
    def v4_decrypt_gcm(key, blob, aad=b""):
        """Standard 12-byte nonce AES-256-GCM decryption."""
        if len(blob) < V4_NONCE_LEN + V4_TAG_LEN:
            return None
        nonce = blob[:V4_NONCE_LEN]
        ct = blob[V4_NONCE_LEN:-V4_TAG_LEN]
        tag = blob[-V4_TAG_LEN:]
        try:
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=V4_TAG_LEN)
            if aad:
                cipher.update(aad)
            return cipher.decrypt_and_verify(ct, tag)
        except (ValueError, KeyError):
            return None

    @staticmethod
    def ensure_no_symlink_components(path):
        """Reject any existing symlink along the path from filesystem root down to `path`."""
        abs_path = os.path.abspath(path)
        drive, tail = os.path.splitdrive(abs_path)
        parts = [p for p in tail.replace("\\", "/").split("/") if p]
        cur = drive + os.sep if drive else os.sep
        mac_os_roots = {"/tmp", "/var", "/etc"} if sys.platform == "darwin" else set()
        for idx, part in enumerate(parts):
            cur = os.path.join(cur, part)
            if idx == 0 and cur in mac_os_roots:
                continue
            if os.path.exists(cur) or os.path.islink(cur):
                if os.path.islink(cur):
                    raise ValueError(f"Refusing path through symlink: {cur}")

    @staticmethod
    def is_same_file(path_a, path_b):
        """Detect identical files across symlinks and hard links."""
        if not path_a or not path_b:
            return False
        if os.path.realpath(path_a) == os.path.realpath(path_b):
            return True
        try:
            if os.path.exists(path_a) and os.path.exists(path_b):
                return os.path.samefile(path_a, path_b)
        except OSError:
            pass
        return False

    @staticmethod
    def atomic_publish_file(tmp_path, dest_path, allow_overwrite=False):
        """Publish `tmp_path` to `dest_path` atomically, with no-clobber guarantee when `allow_overwrite=False`."""
        dest_abs = os.path.abspath(dest_path)
        if allow_overwrite:
            os.replace(tmp_path, dest_abs)
            return

        if os.path.exists(dest_abs) or os.path.islink(dest_abs):
            raise FileExistsError(f"Output file already exists: {dest_abs}")

        try:
            os.link(tmp_path, dest_abs)
            os.unlink(tmp_path)
            return
        except FileExistsError:
            raise
        except OSError:
            # Fallback when hardlinks are disallowed (e.g. FAT32 or restricted sandboxes):
            # O_CREAT | O_EXCL atomically reserves the target path without clobbering.
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_BINARY"):
                flags |= os.O_BINARY
            fd = os.open(dest_abs, flags, 0o600)
            copied_ok = False
            try:
                with os.fdopen(fd, "wb") as fout, open(tmp_path, "rb") as fin:
                    shutil.copyfileobj(fin, fout, length=65536)
                    fout.flush()
                    os.fsync(fout.fileno())
                copied_ok = True
            finally:
                if not copied_ok and os.path.exists(dest_abs):
                    try:
                        os.remove(dest_abs)
                    except OSError:
                        pass
            CryptoEngine.secure_delete_file(tmp_path, passes=1)

    @staticmethod
    def secure_delete_file(file_path, passes=2):
        """
        Best-effort overwrite-and-unlink:
        Overwrites with cryptographic random bytes (default 1 pass) + final zero pass,
        flushes & fsyncs, renames to a random filename to scrub metadata, then unlinks.

        Limitations: cannot guarantee physical erasure across SSD/NVMe wear-leveling, TRIM,
        copy-on-write storage, filesystem journals, VSS/snapshots, backups, or cached OS writes.
        """
        try:
            if not os.path.exists(file_path) or not os.path.isfile(file_path):
                return False

            file_size = os.path.getsize(file_path)
            chunk_size = 65536
            zero_chunk = b"\x00" * chunk_size
            random_passes = max(1, passes - 1) if passes >= 2 else max(0, passes)

            with open(file_path, "r+b") as f:
                for _ in range(random_passes):
                    f.seek(0)
                    remaining = file_size
                    while remaining > 0:
                        to_write = min(chunk_size, remaining)
                        f.write(secrets.token_bytes(to_write))
                        remaining -= to_write
                    f.flush()
                    os.fsync(f.fileno())

                # Final zero pass
                f.seek(0)
                remaining = file_size
                while remaining > 0:
                    to_write = min(chunk_size, remaining)
                    f.write(zero_chunk[:to_write])
                    remaining -= to_write
                f.flush()
                os.fsync(f.fileno())

            # Scrub filename entry before unlink
            parent_dir = os.path.dirname(os.path.abspath(file_path))
            rand_name = os.path.join(parent_dir, secrets.token_hex(16) + ".tmp")
            os.replace(file_path, rand_name)
            os.remove(rand_name)
            return True
        except Exception as e:
            print(f"Error in secure deletion: {e}")
            return False

    @staticmethod
    def wipe_source_files_checked(paths, exclude_path):
        """
        Best-effort overwrite-and-unlink across multiple candidate source paths.
        Skips directories, duplicate aliases of the same file, and `exclude_path`.
        Returns `(succeeded, failed)` path lists.
        """
        unique_targets = []
        for path in paths:
            if not path or os.path.isdir(path) or CryptoEngine.is_same_file(path, exclude_path):
                continue
            if any(
                os.path.abspath(prev) == os.path.abspath(path)
                or CryptoEngine.is_same_file(prev, path)
                for prev in unique_targets
            ):
                continue
            unique_targets.append(path)

        succeeded = []
        failed = []
        for path in unique_targets:
            if CryptoEngine.secure_delete_file(path):
                succeeded.append(path)
            else:
                failed.append(path)
        return succeeded, failed


class PasswordGenerator:
    """Cryptographically random decoy password generator using `secrets`."""

    common_words = [
        "password", "welcome", "monkey", "dragon", "football", "baseball", "superman",
        "batman", "trustno1", "sunshine", "master", "hello", "freedom", "love", "princess",
        "shadow", "summer", "winter", "coffee", "guitar", "soccer", "flower", "secret"
    ]

    # Expanded EFF-style memorable Diceware word pool
    strong_words = [
        "Thunder", "Lightning", "Mountain", "Fortress", "Quantum", "Nebula", "Galaxy",
        "Infinity", "Horizon", "Cascade", "Vertex", "Matrix", "Cipher", "Crystal",
        "Anchor", "Beacon", "Canyon", "Dolphin", "Emerald", "Falcon", "Glacier",
        "Harbor", "Ivory", "Juniper", "Kestrel", "Lantern", "Monarch", "Nautilus",
        "Obsidian", "Pinnacle", "Quarry", "Redwood", "Sapphire", "Timber", "Umbra",
        "Vanguard", "Willow", "Zephyr", "Aegis", "Bramble", "Compass", "Daybreak",
        "Equinox", "Flint", "Granite", "Halcyon", "Ironwood", "Jasmine", "Keystone"
    ]

    @staticmethod
    def generate_weak():
        """Generate a realistic weak-looking decoy password using CSPRNG."""
        word = secrets.choice(PasswordGenerator.common_words).lower()
        choice_idx = secrets.randbelow(3)
        if choice_idx == 0:
            return word + str(secrets.randbelow(10000))
        elif choice_idx == 1:
            return word + str(1960 + secrets.randbelow(51))
        else:
            return word.replace('a', '@').replace('e', '3') + str(secrets.randbelow(100))

    @staticmethod
    def generate_strong(min_length=12):
        """Generate a high-entropy passphrase-style decoy password using CSPRNG."""
        word1 = secrets.choice(PasswordGenerator.strong_words)
        word2 = secrets.choice(PasswordGenerator.strong_words)
        word3 = secrets.choice(PasswordGenerator.strong_words)
        number = 100 + secrets.randbelow(900)
        special = secrets.choice("!@#$%^&*")
        password = f"{word1}{special}{number}{word2}"
        if len(password) < min_length:
            password = f"{password}-{word3}"
        while len(password) < min_length:
            password += str(secrets.randbelow(10))
        return password


class PasswordStrength:
    """Calculate password strength and provide visual feedback."""

    @staticmethod
    def calculate_strength(password):
        if not password:
            return 0, "No Password", Theme.TEXT_DISABLED

        score = 0
        length = len(password)
        if length >= 8:
            score += 1
        if length >= 12:
            score += 1
        if length >= 16:
            score += 1
        if re.search(r'[a-z]', password):
            score += 1
        if re.search(r'[A-Z]', password):
            score += 1
        if re.search(r'\d', password):
            score += 1
        if re.search(r'[^a-zA-Z0-9]', password):
            score += 1
        if re.search(r'(password|123456|qwerty)', password.lower()):
            score -= 2

        score = max(0, score)
        if score <= 2:
            return score, "Weak", Theme.ERROR
        elif score <= 4:
            return score, "Medium", Theme.WARNING
        elif score <= 6:
            return score, "Strong", Theme.SUCCESS
        else:
            return score, "Very Strong", "#00ff88"


class SelfDestructService:
    """Handles v0x04 self-destruct secure file wiping."""

    @staticmethod
    def secure_wipe_file(file_path):
        """Securely wipe target file using realistic random + zero overwrite + rename + unlink."""
        return CryptoEngine.secure_delete_file(file_path, passes=2)


class CompressionService:
    """Handles in-memory and streaming lossless compression."""

    @staticmethod
    def compress_if_beneficial(data):
        try:
            original_size = len(data)
            compressed = zlib.compress(data, level=9)
            compressed_size = len(compressed)

            if original_size > 0 and compressed_size < original_size * 0.95:
                savings_percent = ((original_size - compressed_size) / original_size) * 100
                stats = {
                    'compressed': True,
                    'original_size': original_size,
                    'final_size': compressed_size,
                    'savings_percent': savings_percent,
                }
                return compressed, True, stats
            else:
                stats = {
                    'compressed': False,
                    'original_size': original_size,
                    'final_size': original_size,
                    'savings_percent': 0,
                }
                return data, False, stats
        except Exception:
            stats = {
                'compressed': False,
                'original_size': len(data),
                'final_size': len(data),
                'savings_percent': 0,
            }
            return data, False, stats

    @staticmethod
    def decompress_if_needed(data, was_compressed):
        if was_compressed:
            try:
                return zlib.decompress(data)
            except Exception as exc:
                raise ValueError("Decompression failed - corrupted data") from exc
        return data

    @staticmethod
    def stream_compress_if_beneficial(src_path, temp_dir):
        """
        Stream-compress a file on disk using bounded RAM.
        Returns (stream_path, was_compressed, original_size, final_size, temp_files_to_cleanup).
        """
        original_size = os.path.getsize(src_path)
        if original_size == 0:
            return src_path, False, 0, 0, []

        fd, comp_path = tempfile.mkstemp(prefix="hc_cmp_", dir=temp_dir)
        os.close(fd)
        comp_obj = zlib.compressobj(level=6)
        comp_size = 0

        try:
            with open(src_path, "rb") as fin, open(comp_path, "wb") as fout:
                while True:
                    chunk = fin.read(65536)
                    if not chunk:
                        break
                    out = comp_obj.compress(chunk)
                    if out:
                        fout.write(out)
                        comp_size += len(out)
                tail = comp_obj.flush()
                if tail:
                    fout.write(tail)
                    comp_size += len(tail)

            if comp_size < original_size * 0.95:
                return comp_path, True, original_size, comp_size, [comp_path]
            else:
                CryptoEngine.secure_delete_file(comp_path, passes=1)
                return src_path, False, original_size, original_size, []
        except Exception:
            if os.path.exists(comp_path):
                CryptoEngine.secure_delete_file(comp_path, passes=1)
            raise


# ═══════════════════════════════════════════════════════════════════════
# FOLDER VAULT (SAFE TAR) HELPERS
# ═══════════════════════════════════════════════════════════════════════

class VaultArchiveService:
    """Creates and safely extracts TAR folder vaults without path traversal/symlink exploits."""

    @staticmethod
    def create_tar_from_folder(folder_path, temp_dir):
        folder_path = os.path.abspath(folder_path)
        if not os.path.isdir(folder_path):
            raise ValueError(f"Not a directory: {folder_path}")

        base_name = os.path.basename(os.path.normpath(folder_path)) or "vault"
        fd, tar_path = tempfile.mkstemp(prefix="hc_tar_", suffix=".tar", dir=temp_dir)
        os.close(fd)

        try:
            with tarfile.open(tar_path, "w") as tf:
                tf.add(folder_path, arcname=base_name, recursive=True)
            return tar_path, f"{base_name}.tar"
        except Exception:
            if os.path.exists(tar_path):
                CryptoEngine.secure_delete_file(tar_path, passes=1)
            raise

    @staticmethod
    def _truncate_utf8(text, max_bytes):
        """Truncate string cleanly at a valid UTF-8 character boundary."""
        encoded = text.encode("utf-8")
        if len(encoded) <= max_bytes:
            return encoded
        truncated = encoded[:max_bytes]
        while truncated:
            try:
                truncated.decode("utf-8")
                return truncated
            except UnicodeDecodeError:
                truncated = truncated[:-1]
        return b""

    @staticmethod
    def _sanitize_display_name(raw_name):
        """Sanitize decrypted slot filename to prevent path injection."""
        cleaned = raw_name.replace("\x00", "").replace("\\", "/")
        base = cleaned.split("/")[-1].strip()
        if not base or base in (".", ".."):
            return "decrypted.bin"
        return base

    @staticmethod
    def safe_extract_tar(tar_path, dest_dir, allow_overwrite=False):
        dest_abs = os.path.abspath(dest_dir)
        CryptoEngine.ensure_no_symlink_components(dest_abs)

        with tarfile.open(tar_path, "r") as tf:
            members = tf.getmembers()
            seen_files = set()
            seen_dirs = set()
            validated = []

            # Pre-validate every member, checking traversal, duplicates, and file/dir conflicts
            for member in members:
                if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                    raise ValueError(f"Blocked unsafe tar member type: {member.name}")
                if not (member.isfile() or member.isdir()):
                    raise ValueError(f"Blocked unsupported tar member: {member.name}")

                if "\x00" in member.name:
                    raise ValueError(f"Blocked NUL byte in tar member: {member.name}")

                norm_name = member.name.replace("\\", "/")
                if os.path.isabs(norm_name) or norm_name.startswith("/") or re.match(r"^[A-Za-z]:", norm_name):
                    raise ValueError(f"Blocked absolute path in tar: {member.name}")

                parts = [p for p in norm_name.split("/") if p and p != "."]
                if any(p == ".." for p in parts):
                    raise ValueError(f"Blocked path traversal in tar: {member.name}")
                if not parts:
                    continue

                rel_key = "/".join(parts)
                # Ensure all parent segments are not previously registered as regular files
                for idx in range(1, len(parts)):
                    parent_key = "/".join(parts[:idx])
                    if parent_key in seen_files:
                        raise ValueError(f"Blocked file/directory conflict in tar: {member.name}")
                    seen_dirs.add(parent_key)

                if member.isdir():
                    if rel_key in seen_files:
                        raise ValueError(f"Blocked file/directory conflict in tar: {member.name}")
                    seen_dirs.add(rel_key)
                else:
                    if rel_key in seen_dirs or rel_key in seen_files:
                        raise ValueError(f"Blocked duplicate or conflicting tar member: {member.name}")
                    seen_files.add(rel_key)

                validated.append((member, parts))

            # Require non-existent target directory when allow_overwrite=False (atomic rename publish)
            if os.path.exists(dest_abs) or os.path.islink(dest_abs):
                if not allow_overwrite:
                    raise FileExistsError(f"Destination directory already exists (use a new path or allow overwrite): {dest_abs}")
                if not os.path.isdir(dest_abs) or os.path.islink(dest_abs):
                    raise FileExistsError(f"Destination exists and is not a regular directory: {dest_abs}")

            # Extract into a private staging directory adjacent to dest_abs (for atomic rename)
            dest_parent = os.path.dirname(dest_abs) or "."
            os.makedirs(dest_parent, exist_ok=True)
            CryptoEngine.ensure_no_symlink_components(dest_parent)
            stage_root = tempfile.mkdtemp(prefix=".hc_tar_stage_", dir=dest_parent)
            backup_root = None
            try:
                try:
                    os.chmod(stage_root, 0o700)
                except Exception:
                    pass
                stage_real = os.path.realpath(stage_root)

                for member, parts in validated:
                    target_path = os.path.join(stage_real, *parts)
                    target_real = os.path.realpath(target_path)
                    if target_real != stage_real and not target_real.startswith(stage_real + os.sep):
                        raise ValueError(f"Blocked escaping tar path: {member.name}")

                    if member.isdir():
                        os.makedirs(target_path, exist_ok=True)
                    else:
                        os.makedirs(os.path.dirname(target_path), exist_ok=True)
                        src_f = tf.extractfile(member)
                        if src_f is None:
                            continue
                        with src_f, open(target_path, "wb") as out_f:
                            shutil.copyfileobj(src_f, out_f, length=65536)

                # Atomic publish when destination does not yet exist
                if not (os.path.exists(dest_abs) or os.path.islink(dest_abs)):
                    os.replace(stage_real, dest_abs)
                    return

                if not allow_overwrite:
                    raise FileExistsError(f"Destination directory appeared concurrently: {dest_abs}")

                # Transactional overwrite publish with backup-and-rollback
                dest_real = os.path.realpath(dest_abs)
                backup_root = tempfile.mkdtemp(prefix=".hc_tar_bak_", dir=dest_parent)
                moved_new = []
                backed_up = []  # list of (original_dst, backup_path)

                try:
                    for idx, (member, parts) in enumerate(validated):
                        src_item = os.path.join(stage_real, *parts)
                        dst_item = os.path.join(dest_real, *parts)
                        if os.path.islink(dst_item):
                            raise ValueError(f"Blocked symlink target in destination: {dst_item}")

                        if member.isdir():
                            if os.path.exists(dst_item):
                                if not os.path.isdir(dst_item):
                                    bak_path = os.path.join(backup_root, f"bak_{idx}")
                                    os.replace(dst_item, bak_path)
                                    backed_up.append((dst_item, bak_path))
                                    os.makedirs(dst_item, exist_ok=False)
                                    moved_new.append(dst_item)
                            else:
                                os.makedirs(dst_item, exist_ok=False)
                                moved_new.append(dst_item)
                        else:
                            dst_parent_dir = os.path.dirname(dst_item)
                            if not os.path.exists(dst_parent_dir):
                                os.makedirs(dst_parent_dir, exist_ok=True)
                            if os.path.exists(dst_item):
                                if os.path.isdir(dst_item):
                                    bak_path = os.path.join(backup_root, f"bak_{idx}")
                                    os.replace(dst_item, bak_path)
                                    backed_up.append((dst_item, bak_path))
                                else:
                                    bak_path = os.path.join(backup_root, f"bak_{idx}")
                                    os.replace(dst_item, bak_path)
                                    backed_up.append((dst_item, bak_path))
                            os.replace(src_item, dst_item)
                            moved_new.append(dst_item)
                except Exception:
                    # Roll back newly created/moved paths, then restore backups
                    for created in reversed(moved_new):
                        try:
                            if os.path.isdir(created):
                                shutil.rmtree(created, ignore_errors=True)
                            elif os.path.exists(created):
                                os.remove(created)
                        except OSError:
                            pass
                    for orig_dst, bak_path in reversed(backed_up):
                        try:
                            os.makedirs(os.path.dirname(orig_dst), exist_ok=True)
                            os.replace(bak_path, orig_dst)
                        except OSError:
                            pass
                    raise
            finally:
                if backup_root and os.path.exists(backup_root):
                    shutil.rmtree(backup_root, ignore_errors=True)
                if os.path.exists(stage_root):
                    shutil.rmtree(stage_root, ignore_errors=True)


# ═══════════════════════════════════════════════════════════════════════
# ENCRYPTION SERVICE (v0x04 Streaming + Legacy v0x03)
# ═══════════════════════════════════════════════════════════════════════

class EncryptionService:
    """Handles v0x04 zero-leak streaming encryption and legacy v0x03 encryption."""

    @staticmethod
    def _calc_cipher_len(plain_len, chunk_size=V4_DEFAULT_CHUNK_SIZE):
        if plain_len == 0:
            return V4_NONCE_LEN + V4_TAG_LEN
        num_chunks = (plain_len + chunk_size - 1) // chunk_size
        return plain_len + (num_chunks * (V4_NONCE_LEN + V4_TAG_LEN))

    @staticmethod
    def _write_random_bytes(fout, count):
        chunk = 65536
        remaining = count
        while remaining > 0:
            n = min(chunk, remaining)
            fout.write(secrets.token_bytes(n))
            remaining -= n

    @staticmethod
    def _stream_encrypt_chunks(src_stream, plain_len, payload_key, fout, chunk_size=V4_DEFAULT_CHUNK_SIZE):
        if plain_len == 0:
            nonce = secrets.token_bytes(V4_NONCE_LEN)
            aad = V4_CHUNK_AAD_STRUCT.pack(b"HCRYPT4-CHK", 0, 1)
            cipher = AES.new(payload_key, AES.MODE_GCM, nonce=nonce, mac_len=V4_TAG_LEN)
            cipher.update(aad)
            ct, tag = cipher.encrypt_and_digest(b"")
            fout.write(nonce + ct + tag)
            return

        remaining = plain_len
        chunk_idx = 0
        while remaining > 0:
            to_read = min(chunk_size, remaining)
            buf = src_stream.read(to_read)
            if len(buf) != to_read:
                raise IOError("Unexpected EOF while streaming input payload")
            remaining -= len(buf)
            is_last = 1 if remaining == 0 else 0
            nonce = secrets.token_bytes(V4_NONCE_LEN)
            aad = V4_CHUNK_AAD_STRUCT.pack(b"HCRYPT4-CHK", chunk_idx, is_last)
            cipher = AES.new(payload_key, AES.MODE_GCM, nonce=nonce, mac_len=V4_TAG_LEN)
            cipher.update(aad)
            ct, tag = cipher.encrypt_and_digest(buf)
            fout.write(nonce)
            fout.write(ct)
            fout.write(tag)
            chunk_idx += 1

    @staticmethod
    def _prepare_slot_input(spec, temp_dir):
        """
        Prepare a payload spec dict into a streamable file + metadata.
        spec keys:
          - password: str
          - keyfile_path: str | None
          - keyfile_bytes: bytes | None
          - path: str | None (file or directory)
          - data: bytes | None (in-memory bytes alternative to path)
          - filename: str | None (override filename)
        """
        temp_files = []
        is_archive = False

        if spec.get("path"):
            in_path = spec["path"]
            if os.path.isdir(in_path):
                is_archive = True
                tar_path, arc_name = VaultArchiveService.create_tar_from_folder(in_path, temp_dir)
                temp_files.append(tar_path)
                raw_path = tar_path
                display_name = spec.get("filename") or arc_name
            elif os.path.isfile(in_path):
                raw_path = in_path
                display_name = spec.get("filename") or os.path.basename(in_path)
            else:
                raise FileNotFoundError(f"Input path does not exist: {in_path}")

            stream_path, was_comp, orig_size, final_size, comp_temps = CompressionService.stream_compress_if_beneficial(
                raw_path, temp_dir
            )
            temp_files.extend(comp_temps)
        elif spec.get("data") is not None:
            raw_data = spec["data"]
            orig_size = len(raw_data)
            comp_data, was_comp, _ = CompressionService.compress_if_beneficial(raw_data)
            final_size = len(comp_data)
            fd, mem_path = tempfile.mkstemp(prefix="hc_mem_", dir=temp_dir)
            os.close(fd)
            with open(mem_path, "wb") as f:
                f.write(comp_data)
            temp_files.append(mem_path)
            stream_path = mem_path
            display_name = spec.get("filename") or "decrypted.bin"
        else:
            raise ValueError("Slot spec must provide either 'path' or 'data'")

        savings_percent = ((orig_size - final_size) / orig_size * 100.0) if (was_comp and orig_size > 0) else 0.0
        stats = {
            "compressed": was_comp,
            "is_archive": is_archive,
            "original_size": orig_size,
            "final_size": final_size,
            "savings_percent": savings_percent,
        }

        return {
            "slot_type": V4_SLOT_TYPE_PAYLOAD,
            "password": spec["password"],
            "keyfile_path": spec.get("keyfile_path"),
            "keyfile_bytes": spec.get("keyfile_bytes"),
            "stream_path": stream_path,
            "is_compressed": was_comp,
            "is_archive": is_archive,
            "original_size": orig_size,
            "final_size": final_size,
            "display_name": display_name,
            "stats": stats,
            "temp_files": temp_files,
        }

    @staticmethod
    def encrypt_v4_container(
        output_path,
        payload_specs,
        padding_target_mb=0.0,
        selfdestruct_password=None,
        selfdestruct_keyfile_path=None,
        carrier_path=None,
        progress_callback=None,
        allow_overwrite=False,
    ):
        """
        Write a zero-leak v0x04 streaming container (optionally disguised inside `carrier_path`).
        All active slots (real + decoys + optional self-destruct) are randomly placed across
        the 8-slot header table and shuffled in the data region with CSPRNG gaps.
        """
        total_slots = len(payload_specs) + (1 if selfdestruct_password else 0)
        if total_slots < 1:
            raise ValueError("At least one payload slot is required")
        if total_slots > V4_MAX_SLOTS:
            raise ValueError(f"v0x04 supports at most {V4_MAX_SLOTS} total slots (real + decoys + self-destruct)")

        # Reject symlink components and hardlink/path collisions with inputs, keyfiles, or carrier
        CryptoEngine.ensure_no_symlink_components(output_path)
        out_real = os.path.realpath(output_path)
        if carrier_path:
            if not os.path.isfile(carrier_path):
                raise FileNotFoundError(f"Carrier file not found: {carrier_path}")
            if CryptoEngine.is_same_file(carrier_path, output_path):
                raise ValueError("Output path cannot overwrite the carrier file")

        # Check for colliding (password, keyfile) credentials and path/hardlink collisions
        seen_creds = set()
        for spec in payload_specs:
            CryptoEngine.validate_keyfile_for_encrypt(
                keyfile_path=spec.get("keyfile_path"),
                keyfile_bytes=spec.get("keyfile_bytes"),
            )
            in_path = spec.get("path")
            if in_path:
                in_real = os.path.realpath(in_path)
                if CryptoEngine.is_same_file(in_path, output_path) or (
                    os.path.isdir(in_real) and out_real.startswith(in_real + os.sep)
                ):
                    raise ValueError(f"Output path cannot overwrite or reside inside input path: {in_path}")
            kf_path = spec.get("keyfile_path")
            if kf_path and CryptoEngine.is_same_file(kf_path, output_path):
                raise ValueError(f"Output path cannot overwrite keyfile: {kf_path}")

            cred = CryptoEngine.combine_secret(
                spec["password"],
                keyfile_path=spec.get("keyfile_path"),
                keyfile_bytes=spec.get("keyfile_bytes"),
            )
            if cred in seen_creds:
                raise ValueError("All real, decoy, and self-destruct credentials (password + keyfile) must be distinct")
            seen_creds.add(cred)

        if selfdestruct_password:
            CryptoEngine.validate_keyfile_for_encrypt(keyfile_path=selfdestruct_keyfile_path)
            if selfdestruct_keyfile_path and CryptoEngine.is_same_file(selfdestruct_keyfile_path, output_path):
                raise ValueError("Output path cannot overwrite self-destruct keyfile")
            sd_cred = CryptoEngine.combine_secret(selfdestruct_password, keyfile_path=selfdestruct_keyfile_path)
            if sd_cred in seen_creds:
                raise ValueError("Self-destruct credential must differ from all real and decoy credentials")
            seen_creds.add(sd_cred)

        if not allow_overwrite and (os.path.exists(output_path) or os.path.islink(output_path)):
            raise FileExistsError(f"Output file already exists: {output_path}")

        temp_dir = tempfile.mkdtemp(prefix="hc_work_")
        prepared_slots = []
        all_temp_files = []
        tmp_out_path = None

        try:
            if progress_callback:
                progress_callback("Preparing & compressing inputs...", 15)

            for spec in payload_specs:
                prep = EncryptionService._prepare_slot_input(spec, temp_dir)
                prepared_slots.append(prep)
                all_temp_files.extend(prep["temp_files"])

            if selfdestruct_password:
                prepared_slots.append({
                    "slot_type": V4_SLOT_TYPE_SELFDESTRUCT,
                    "password": selfdestruct_password,
                    "keyfile_path": selfdestruct_keyfile_path,
                    "keyfile_bytes": None,
                })

            # Shuffle slot indices across [0..V4_MAX_SLOTS-1]
            sys_rng = secrets.SystemRandom()
            assigned_indices = sys_rng.sample(range(V4_MAX_SLOTS), len(prepared_slots))
            for slot_info, slot_idx in zip(prepared_slots, assigned_indices):
                slot_info["slot_index"] = slot_idx

            # Separate payload slots and shuffle their physical placement order in the data region
            payload_slots = [s for s in prepared_slots if s["slot_type"] == V4_SLOT_TYPE_PAYLOAD]
            placement_order = list(payload_slots)
            sys_rng.shuffle(placement_order)

            for s in placement_order:
                s["cipher_len"] = EncryptionService._calc_cipher_len(s["final_size"], V4_DEFAULT_CHUNK_SIZE)
                s["payload_key"] = secrets.token_bytes(32)

            # Compute randomized gaps + target padding
            num_gaps = len(placement_order) + 1
            base_gaps = [1024 + secrets.randbelow(4096) for _ in range(num_gaps)]
            total_payload_bytes = sum(s["cipher_len"] for s in placement_order)
            min_container_size = V4_HEADER_LEN + sum(base_gaps) + total_payload_bytes

            target_bytes = int(padding_target_mb * 1024 * 1024) if padding_target_mb > 0 else 0
            if target_bytes > min_container_size:
                extra_padding = target_bytes - min_container_size
                # Randomly split extra padding across gaps
                weights = [1 + secrets.randbelow(100) for _ in range(num_gaps)]
                total_w = sum(weights)
                allocated = 0
                for idx in range(num_gaps - 1):
                    add = (extra_padding * weights[idx]) // total_w
                    base_gaps[idx] += add
                    allocated += add
                base_gaps[-1] += (extra_padding - allocated)

            container_salt = secrets.token_bytes(V4_SALT_LEN)

            if progress_callback:
                progress_callback("Encrypting stream & building vault...", 40)

            out_parent = os.path.dirname(os.path.abspath(output_path))
            if out_parent:
                os.makedirs(out_parent, exist_ok=True)

            fd_out, tmp_out_path = tempfile.mkstemp(prefix=".hc_tmp_", dir=out_parent or ".")
            os.close(fd_out)

            with open(tmp_out_path, "wb") as fout:
                container_offset = 0
                if carrier_path:
                    with open(carrier_path, "rb") as fcar:
                        while True:
                            buf = fcar.read(65536)
                            if not buf:
                                break
                            fout.write(buf)
                    container_offset = fout.tell()

                # Reserve space for salt + 8 encrypted slot headers
                fout.write(b"\x00" * V4_HEADER_LEN)

                # Stream gaps + encrypted payload chunks in shuffled order
                total_slots_to_stream = max(1, len(placement_order))
                for idx, slot_info in enumerate(placement_order):
                    EncryptionService._write_random_bytes(fout, base_gaps[idx])
                    slot_info["data_offset"] = fout.tell() - container_offset - V4_HEADER_LEN

                    with open(slot_info["stream_path"], "rb") as fin:
                        EncryptionService._stream_encrypt_chunks(
                            fin,
                            slot_info["final_size"],
                            slot_info["payload_key"],
                            fout,
                            V4_DEFAULT_CHUNK_SIZE,
                        )

                    if progress_callback:
                        pct = 40 + int(((idx + 1) / total_slots_to_stream) * 35)
                        progress_callback(f"Encrypted slot {idx + 1}/{total_slots_to_stream}...", pct)

                # Trailing random gap
                EncryptionService._write_random_bytes(fout, base_gaps[-1])

                # Derive Argon2id header keys and encrypt each active slot header
                if progress_callback:
                    progress_callback("Deriving Argon2id slot keys...", 80)

                encrypted_headers = [secrets.token_bytes(V4_SLOT_ENC_LEN) for _ in range(V4_MAX_SLOTS)]
                for slot_info in prepared_slots:
                    s_idx = slot_info["slot_index"]
                    master_key = CryptoEngine.derive_v4_master_key(
                        slot_info["password"],
                        container_salt,
                        keyfile_path=slot_info.get("keyfile_path"),
                        keyfile_bytes=slot_info.get("keyfile_bytes"),
                    )
                    hdr_key = CryptoEngine.derive_v4_slot_header_key(master_key, s_idx)

                    if slot_info["slot_type"] == V4_SLOT_TYPE_SELFDESTRUCT:
                        plain_hdr = V4_SLOT_STRUCT.pack(
                            V4_SLOT_MAGIC,
                            V4_SLOT_TYPE_SELFDESTRUCT,
                            0,
                            secrets.token_bytes(32),
                            0,
                            0,
                            0,
                            V4_DEFAULT_CHUNK_SIZE,
                            0,
                            0,
                            secrets.token_bytes(V4_MAX_NAME_LEN),
                        )
                    else:
                        flags = 0
                        if slot_info["is_compressed"]:
                            flags |= V4_FLAG_COMPRESSED
                        if slot_info["is_archive"]:
                            flags |= V4_FLAG_ARCHIVE

                        name_utf8 = VaultArchiveService._truncate_utf8(slot_info["display_name"], V4_MAX_NAME_LEN)
                        # Pad name buffer with random bytes after name_len for uniformity
                        if len(name_utf8) < V4_MAX_NAME_LEN:
                            padded_name = name_utf8 + secrets.token_bytes(V4_MAX_NAME_LEN - len(name_utf8))
                        else:
                            padded_name = name_utf8

                        plain_hdr = V4_SLOT_STRUCT.pack(
                            V4_SLOT_MAGIC,
                            V4_SLOT_TYPE_PAYLOAD,
                            flags,
                            slot_info["payload_key"],
                            slot_info["data_offset"],
                            slot_info["cipher_len"],
                            slot_info["final_size"],
                            V4_DEFAULT_CHUNK_SIZE,
                            slot_info["original_size"],
                            len(name_utf8),
                            padded_name,
                        )

                    aad = b"HCRYPT4-SLOT" + bytes([s_idx])
                    encrypted_headers[s_idx] = CryptoEngine.v4_encrypt_gcm(hdr_key, plain_hdr, aad=aad)

                # Seek back and write container_salt + all 8 slot headers
                end_pos = fout.tell()
                fout.seek(container_offset)
                fout.write(container_salt)
                for hdr_blob in encrypted_headers:
                    fout.write(hdr_blob)
                fout.seek(end_pos)

                # Append 368-byte carrier footer table (8 * 44B encrypted entries + 16B salt)
                # so every credential (real, decoys, self-destruct) locates container_offset identically.
                if carrier_path:
                    footer_salt = secrets.token_bytes(V4_CARRIER_SALT_LEN)
                    footer_slots = [secrets.token_bytes(V4_CARRIER_ENC_LEN) for _ in range(V4_MAX_SLOTS)]
                    plain_carrier = V4_CARRIER_PLAIN_STRUCT.pack(container_offset, V4_CARRIER_MAGIC)
                    for slot_info in prepared_slots:
                        s_idx = slot_info["slot_index"]
                        f_master = CryptoEngine.derive_v4_master_key(
                            slot_info["password"],
                            footer_salt,
                            keyfile_path=slot_info.get("keyfile_path"),
                            keyfile_bytes=slot_info.get("keyfile_bytes"),
                        )
                        f_key = HKDF(
                            master=f_master,
                            key_len=32,
                            salt=b"hcrypt-v4-carr-ftr",
                            hashmod=SHA256,
                            context=b"carr-" + bytes([s_idx]),
                        )
                        footer_slots[s_idx] = CryptoEngine.v4_encrypt_gcm(
                            f_key,
                            plain_carrier,
                            aad=b"HCRYPT4-CARR" + bytes([s_idx]),
                        )
                    for f_blob in footer_slots:
                        fout.write(f_blob)
                    fout.write(footer_salt)

                final_file_size = fout.tell()
                fout.flush()
                os.fsync(fout.fileno())

            CryptoEngine.atomic_publish_file(tmp_out_path, output_path, allow_overwrite=allow_overwrite)
            tmp_out_path = None

            stats_list = [s["stats"] for s in payload_slots]
            return {
                "format_version": "0x04",
                "final_size": final_file_size,
                "carrier_used": bool(carrier_path),
                "slots_stats": stats_list,
            }
        finally:
            if tmp_out_path and os.path.exists(tmp_out_path):
                CryptoEngine.secure_delete_file(tmp_out_path, passes=1)
            for tf in all_temp_files:
                if tf and os.path.exists(tf):
                    CryptoEngine.secure_delete_file(tf, passes=1)
            if os.path.exists(temp_dir):
                shutil.rmtree(temp_dir, ignore_errors=True)

    @staticmethod
    def encrypt_v4_standard(
        real_path_or_data,
        fake_path_or_data,
        real_password,
        output_path,
        real_keyfile_path=None,
        padding_target_mb=0.0,
        selfdestruct_password=None,
        selfdestruct_keyfile_path=None,
        carrier_path=None,
        progress_callback=None,
        allow_overwrite=False,
    ):
        """Standard v0x04 mode: 1 real input + 2 auto-generated decoy passwords for decoy input."""
        fake_password_1 = PasswordGenerator.generate_weak()
        fake_password_2 = PasswordGenerator.generate_strong(max(12, len(real_password)))
        while fake_password_1 == real_password or fake_password_1 == selfdestruct_password:
            fake_password_1 = PasswordGenerator.generate_weak()
        while fake_password_2 in (real_password, fake_password_1, selfdestruct_password):
            fake_password_2 = PasswordGenerator.generate_strong(max(12, len(real_password)))

        def _to_spec(item, pwd, kf_path=None):
            if isinstance(item, (bytes, bytearray)):
                return {"data": bytes(item), "password": pwd, "keyfile_path": kf_path}
            return {"path": item, "password": pwd, "keyfile_path": kf_path}

        specs = [
            _to_spec(real_path_or_data, real_password, real_keyfile_path),
            _to_spec(fake_path_or_data, fake_password_1, real_keyfile_path),
            _to_spec(fake_path_or_data, fake_password_2, real_keyfile_path),
        ]
        result = EncryptionService.encrypt_v4_container(
            output_path=output_path,
            payload_specs=specs,
            padding_target_mb=padding_target_mb,
            selfdestruct_password=selfdestruct_password,
            selfdestruct_keyfile_path=selfdestruct_keyfile_path,
            carrier_path=carrier_path,
            progress_callback=progress_callback,
            allow_overwrite=allow_overwrite,
        )
        result["fake_password_1"] = fake_password_1
        result["fake_password_2"] = fake_password_2
        return result


# ═══════════════════════════════════════════════════════════════════════
# DECRYPTION SERVICE (v0x04 Constant-Count + Carrier)
# ═══════════════════════════════════════════════════════════════════════

V4_CARRIER_TABLE_LEN = (V4_MAX_SLOTS * V4_CARRIER_ENC_LEN) + V4_CARRIER_SALT_LEN  # 8*44 + 16 = 368 bytes


class DecryptionService:
    """Handles v0x04 (direct & carrier) streaming decryption."""

    @staticmethod
    def _probe_v4_header_at(
        fin,
        container_offset,
        password,
        keyfile_path=None,
        keyfile_bytes=None,
        file_size=None,
        max_plain_bytes=V4_DEFAULT_MAX_STREAM_BYTES,
    ):
        """
        Derive Argon2id master key ONCE and probe ALL 8 slots in constant-count order.
        Never breaks early on match so slot position does not leak via timing.
        Validates decrypted header metadata bounds against container size.
        """
        fin.seek(container_offset)
        hdr_blob = fin.read(V4_HEADER_LEN)
        if len(hdr_blob) != V4_HEADER_LEN:
            return None

        container_salt = hdr_blob[:V4_SALT_LEN]
        master_key = CryptoEngine.derive_v4_master_key(
            password,
            container_salt,
            keyfile_path=keyfile_path,
            keyfile_bytes=keyfile_bytes,
        )

        matched_plain = None
        for s_idx in range(V4_MAX_SLOTS):
            start = V4_SALT_LEN + (s_idx * V4_SLOT_ENC_LEN)
            slot_enc = hdr_blob[start:start + V4_SLOT_ENC_LEN]
            hdr_key = CryptoEngine.derive_v4_slot_header_key(master_key, s_idx)
            pt = CryptoEngine.v4_decrypt_gcm(hdr_key, slot_enc, aad=b"HCRYPT4-SLOT" + bytes([s_idx]))
            if pt is not None and len(pt) == V4_SLOT_PLAIN_LEN:
                magic = pt[:4]
                if magic == V4_SLOT_MAGIC and matched_plain is None:
                    matched_plain = pt
        if matched_plain is None:
            return None

        (
            magic,
            slot_type,
            flags,
            payload_key,
            data_offset,
            cipher_len,
            stored_stream_len,
            chunk_size,
            orig_plain_len,
            name_len,
            raw_name,
        ) = V4_SLOT_STRUCT.unpack(matched_plain)

        if slot_type not in (V4_SLOT_TYPE_PAYLOAD, V4_SLOT_TYPE_SELFDESTRUCT):
            raise ValueError("Invalid v0x04 slot type")
        if (flags & ~(V4_FLAG_COMPRESSED | V4_FLAG_ARCHIVE)) != 0:
            raise ValueError("Invalid v0x04 payload flags")
        if name_len > V4_MAX_NAME_LEN:
            raise ValueError("Invalid v0x04 filename length")

        is_compressed = (flags & V4_FLAG_COMPRESSED) != 0
        if slot_type == V4_SLOT_TYPE_SELFDESTRUCT:
            if data_offset != 0 or cipher_len != 0 or stored_stream_len != 0 or orig_plain_len != 0:
                raise ValueError("Invalid v0x04 self-destruct slot metadata")
        elif slot_type == V4_SLOT_TYPE_PAYLOAD:
            if chunk_size < 1024 or chunk_size > 16 * 1024 * 1024:
                raise ValueError("Invalid v0x04 chunk size in slot header")
            if orig_plain_len > min(max_plain_bytes, V4_MAX_PLAIN_BYTES):
                raise ValueError("Authenticated plaintext length exceeds safety limit")
            if not is_compressed and stored_stream_len != orig_plain_len:
                raise ValueError("Uncompressed stream length does not match plaintext length")
            # v0x04 only enables V4_FLAG_COMPRESSED when zlib strictly saves >5%, so stored_stream_len <= orig_plain_len
            if is_compressed and stored_stream_len > orig_plain_len:
                raise ValueError("Compressed stream length exceeds original plaintext length")
            expected_cipher_len = EncryptionService._calc_cipher_len(stored_stream_len, chunk_size)
            if cipher_len != expected_cipher_len:
                raise ValueError("Slot ciphertext length does not match canonical chunk framing")
            if file_size is not None:
                # Carrier containers also append V4_CARRIER_TABLE_LEN at EOF
                trailer_reserve = V4_CARRIER_TABLE_LEN if container_offset > 0 else 0
                available_data = file_size - container_offset - V4_HEADER_LEN - trailer_reserve
                if data_offset + cipher_len > available_data:
                    raise ValueError("Slot payload bounds exceed container size")

        raw_decoded = raw_name[:name_len].decode("utf-8", errors="strict")
        filename = VaultArchiveService._sanitize_display_name(raw_decoded)

        return {
            "container_offset": container_offset,
            "slot_type": slot_type,
            "is_compressed": is_compressed,
            "is_archive": (flags & V4_FLAG_ARCHIVE) != 0,
            "payload_key": payload_key,
            "data_offset": data_offset,
            "cipher_len": cipher_len,
            "stored_stream_len": stored_stream_len,
            "chunk_size": chunk_size,
            "orig_plain_len": orig_plain_len,
            "filename": filename,
        }

    @staticmethod
    def _probe_v4_carrier_footer(fin, file_size, password, keyfile_path=None, keyfile_bytes=None):
        """Check 368-byte carrier footer at EOF in constant-count order (zero plaintext markers)."""
        if file_size < V4_HEADER_LEN + V4_CARRIER_TABLE_LEN:
            return None

        fin.seek(file_size - V4_CARRIER_TABLE_LEN)
        footer_blob = fin.read(V4_CARRIER_TABLE_LEN)
        if len(footer_blob) != V4_CARRIER_TABLE_LEN:
            return None

        footer_salt = footer_blob[-V4_CARRIER_SALT_LEN:]
        f_master = CryptoEngine.derive_v4_master_key(
            password,
            footer_salt,
            keyfile_path=keyfile_path,
            keyfile_bytes=keyfile_bytes,
        )

        matched_offset = None
        for s_idx in range(V4_MAX_SLOTS):
            start = s_idx * V4_CARRIER_ENC_LEN
            enc_entry = footer_blob[start:start + V4_CARRIER_ENC_LEN]
            f_key = HKDF(
                master=f_master,
                key_len=32,
                salt=b"hcrypt-v4-carr-ftr",
                hashmod=SHA256,
                context=b"carr-" + bytes([s_idx]),
            )
            pt = CryptoEngine.v4_decrypt_gcm(f_key, enc_entry, aad=b"HCRYPT4-CARR" + bytes([s_idx]))
            if pt is not None and len(pt) == V4_CARRIER_PLAIN_STRUCT.size:
                c_offset, magic = V4_CARRIER_PLAIN_STRUCT.unpack(pt)
                if magic == V4_CARRIER_MAGIC and matched_offset is None:
                    matched_offset = c_offset

        if matched_offset is None:
            return None
        if matched_offset <= 0 or matched_offset > file_size - V4_HEADER_LEN - V4_CARRIER_TABLE_LEN:
            return None
        return matched_offset

    @staticmethod
    def _stream_decrypt_v4_payload(fin, slot_meta, out_stream):
        """Stream-decrypt authenticated chunks, decompress, and verify exact original plaintext length."""
        data_start = slot_meta["container_offset"] + V4_HEADER_LEN + slot_meta["data_offset"]
        cipher_len = slot_meta["cipher_len"]
        chunk_size = slot_meta["chunk_size"]
        payload_key = slot_meta["payload_key"]
        is_compressed = slot_meta["is_compressed"]
        expected_plain_len = slot_meta["orig_plain_len"]

        fin.seek(data_start)
        decomp = zlib.decompressobj() if is_compressed else None
        remaining_cipher = cipher_len
        chunk_idx = 0
        total_written = 0
        enc_chunk_stride = V4_NONCE_LEN + chunk_size + V4_TAG_LEN

        if cipher_len < V4_NONCE_LEN + V4_TAG_LEN:
            raise ValueError("Corrupted slot ciphertext length")

        while remaining_cipher > 0:
            to_read = min(enc_chunk_stride, remaining_cipher)
            blob = fin.read(to_read)
            if len(blob) != to_read:
                raise ValueError("Unexpected EOF in encrypted payload stream")
            remaining_cipher -= len(blob)
            is_last = 1 if remaining_cipher == 0 else 0

            aad = V4_CHUNK_AAD_STRUCT.pack(b"HCRYPT4-CHK", chunk_idx, is_last)
            pt_chunk = CryptoEngine.v4_decrypt_gcm(payload_key, blob, aad=aad)
            if pt_chunk is None:
                raise ValueError("Chunk authentication failed (corrupted or tampered payload)")

            if decomp is not None:
                remaining_allowed = expected_plain_len - total_written
                if remaining_allowed == 0:
                    extra = decomp.decompress(pt_chunk, max_length=1)
                    if extra or decomp.unconsumed_tail:
                        raise ValueError("Decompressed output exceeds authenticated plaintext length")
                else:
                    out_bytes = decomp.decompress(pt_chunk, max_length=remaining_allowed)
                    if out_bytes:
                        total_written += len(out_bytes)
                        out_stream.write(out_bytes)
                    if decomp.unconsumed_tail:
                        extra = decomp.decompress(decomp.unconsumed_tail, max_length=1)
                        if extra or decomp.unconsumed_tail:
                            raise ValueError("Decompressed output exceeds authenticated plaintext length")
            else:
                total_written += len(pt_chunk)
                if total_written > expected_plain_len:
                    raise ValueError("Decrypted output exceeds authenticated plaintext length")
                out_stream.write(pt_chunk)

            chunk_idx += 1

        if decomp is not None:
            if not decomp.eof or decomp.unused_data:
                raise ValueError("Truncated or trailing data in compressed stream")
            remaining_allowed = expected_plain_len - total_written
            if remaining_allowed == 0:
                tail = decomp.flush(1)
                if tail:
                    raise ValueError("Decompressed output exceeds authenticated plaintext length")
            else:
                tail = decomp.flush(min(65536, remaining_allowed))
                if tail:
                    if total_written + len(tail) > expected_plain_len:
                        raise ValueError("Decompressed output exceeds authenticated plaintext length")
                    total_written += len(tail)
                    out_stream.write(tail)

        if total_written != expected_plain_len:
            raise ValueError("Decrypted plaintext length does not match authenticated header")

    @staticmethod
    def decrypt_v4_file(
        file_path,
        password,
        output_resolver=None,
        keyfile_path=None,
        keyfile_bytes=None,
        progress_callback=None,
        allow_overwrite=False,
        max_inmem_bytes=V4_MAX_INMEM_BYTES,
        max_plain_bytes=V4_DEFAULT_MAX_STREAM_BYTES,
    ):
        """
        Streaming v0x04 decryption (supports standard container & carrier-disguised container).

        If `output_resolver` is provided, it is called with `(slot_meta_dict)` and should return:
          - a destination file path (for single files) or destination folder path (for archives), or
          - None to cancel saving.
        If `output_resolver` is None, returns decrypted bytes in `result['data']` (for small files/CLI/tests).

        Returns a dict or None if no v0x04 slot matched.
        """
        if max_plain_bytes < 0 or max_inmem_bytes < 0:
            raise ValueError("Size limits cannot be negative")
        if not os.path.isfile(file_path):
            return None

        file_size = os.path.getsize(file_path)
        if file_size < V4_HEADER_LEN:
            return None

        if progress_callback:
            progress_callback("Probing encrypted vault...", 20)

        slot_meta = None
        with open(file_path, "rb") as fin:
            slot_meta = DecryptionService._probe_v4_header_at(
                fin,
                0,
                password,
                keyfile_path=keyfile_path,
                keyfile_bytes=keyfile_bytes,
                file_size=file_size,
                max_plain_bytes=max_plain_bytes,
            )

            if slot_meta is None and file_size >= V4_HEADER_LEN + V4_CARRIER_TABLE_LEN:
                c_offset = DecryptionService._probe_v4_carrier_footer(
                    fin, file_size, password, keyfile_path=keyfile_path, keyfile_bytes=keyfile_bytes
                )
                if c_offset is not None:
                    slot_meta = DecryptionService._probe_v4_header_at(
                        fin,
                        c_offset,
                        password,
                        keyfile_path=keyfile_path,
                        keyfile_bytes=keyfile_bytes,
                        file_size=file_size,
                        max_plain_bytes=max_plain_bytes,
                    )

            if slot_meta is None:
                return None

            if slot_meta["slot_type"] == V4_SLOT_TYPE_SELFDESTRUCT:
                # Close handle before secure wipe
                pass
            else:
                if progress_callback:
                    progress_callback("Decrypting authenticated stream...", 55)

                if output_resolver is not None:
                    dest_target = output_resolver(slot_meta)
                    if not dest_target:
                        return {"status": "cancelled", "format_version": "0x04"}

                    can_overwrite = allow_overwrite(slot_meta) if callable(allow_overwrite) else bool(allow_overwrite)
                    dest_abs = os.path.abspath(dest_target)
                    CryptoEngine.ensure_no_symlink_components(dest_abs)

                    if CryptoEngine.is_same_file(dest_abs, file_path):
                        raise ValueError("Output path cannot overwrite the encrypted vault itself")

                    if slot_meta["is_archive"]:
                        temp_dir = tempfile.mkdtemp(prefix="hc_ext_")
                        fd, tar_tmp = tempfile.mkstemp(prefix="hc_v4_", suffix=".tar", dir=temp_dir)
                        os.close(fd)
                        try:
                            with open(tar_tmp, "wb") as fout:
                                DecryptionService._stream_decrypt_v4_payload(fin, slot_meta, fout)
                            if progress_callback:
                                progress_callback("Extracting folder vault safely...", 85)
                            VaultArchiveService.safe_extract_tar(
                                tar_tmp, dest_abs, allow_overwrite=can_overwrite
                            )
                        finally:
                            if os.path.exists(tar_tmp):
                                CryptoEngine.secure_delete_file(tar_tmp, passes=1)
                            shutil.rmtree(temp_dir, ignore_errors=True)
                    else:
                        if not can_overwrite and (os.path.exists(dest_abs) or os.path.islink(dest_abs)):
                            raise FileExistsError(f"Output file already exists: {dest_abs}")
                        dest_parent = os.path.dirname(dest_abs) or "."
                        os.makedirs(dest_parent, exist_ok=True)
                        CryptoEngine.ensure_no_symlink_components(dest_parent)
                        fd_dec, tmp_dec = tempfile.mkstemp(prefix=".hc_dec_", dir=dest_parent)
                        os.close(fd_dec)
                        try:
                            with open(tmp_dec, "wb") as fout:
                                DecryptionService._stream_decrypt_v4_payload(fin, slot_meta, fout)
                                fout.flush()
                                os.fsync(fout.fileno())
                            CryptoEngine.atomic_publish_file(tmp_dec, dest_abs, allow_overwrite=can_overwrite)
                            tmp_dec = None
                        finally:
                            if tmp_dec and os.path.exists(tmp_dec):
                                CryptoEngine.secure_delete_file(tmp_dec, passes=1)

                    return {
                        "status": "ok",
                        "format_version": "0x04",
                        "filename": slot_meta["filename"],
                        "is_archive": slot_meta["is_archive"],
                        "output_path": dest_target,
                        "carrier_detected": slot_meta["container_offset"] > 0,
                    }
                else:
                    if slot_meta["orig_plain_len"] > max_inmem_bytes:
                        raise ValueError(
                            f"Payload ({slot_meta['orig_plain_len']} bytes) exceeds in-memory limit "
                            f"({max_inmem_bytes} bytes); supply output_resolver or --output to stream to disk"
                        )
                    buf = io.BytesIO()
                    DecryptionService._stream_decrypt_v4_payload(fin, slot_meta, buf)
                    return {
                        "status": "ok",
                        "format_version": "0x04",
                        "filename": slot_meta["filename"],
                        "is_archive": slot_meta["is_archive"],
                        "data": buf.getvalue(),
                        "carrier_detected": slot_meta["container_offset"] > 0,
                    }

        # Self-destruct trigger matched (file handle is now closed)
        wipe_ok = SelfDestructService.secure_wipe_file(file_path)
        return {
            "status": "wiped" if wipe_ok else "wipe_failed",
            "format_version": "0x04",
        }

    @staticmethod
    def decrypt_any_file(
        file_path,
        password,
        output_resolver=None,
        keyfile_path=None,
        keyfile_bytes=None,
        progress_callback=None,
        max_v4_file_bytes=16 * 1024 * 1024 * 1024,
        allow_overwrite=False,
        max_inmem_bytes=V4_MAX_INMEM_BYTES,
        max_plain_bytes=V4_DEFAULT_MAX_STREAM_BYTES,
    ):
        """
        v0x04-only streaming decryptor (direct & carrier-disguised containers).
        Trade-off note: Because v0x04 intentionally has no plaintext magic marker
        (for plausible deniability), files >= V4_HEADER_LEN incur up to 2 bounded
        Argon2id probes reading at most 1888 + 368 bytes. Files larger than
        `max_v4_file_bytes` are rejected upfront to bound resource use.
        Legacy v0x03 support has been intentionally removed from v1.1 for security;
        use stable1.0.py to decrypt legacy v0x03 archives.
        """
        if max_plain_bytes < 0 or max_inmem_bytes < 0 or max_v4_file_bytes < 0:
            raise ValueError("Size limits cannot be negative")
        if not os.path.isfile(file_path):
            return None

        file_size = os.path.getsize(file_path)
        if file_size > max_v4_file_bytes:
            raise ValueError(f"Input file exceeds safety size limit ({max_v4_file_bytes} bytes)")

        return DecryptionService.decrypt_v4_file(
            file_path,
            password,
            output_resolver=output_resolver,
            keyfile_path=keyfile_path,
            keyfile_bytes=keyfile_bytes,
            progress_callback=progress_callback,
            allow_overwrite=allow_overwrite,
            max_inmem_bytes=max_inmem_bytes,
            max_plain_bytes=max_plain_bytes,
        )


# ═══════════════════════════════════════════════════════════════════════
# DECOY FILE ENTRY COMPONENT
# ═══════════════════════════════════════════════════════════════════════

class DecoyFileEntry:
    """A single decoy file/folder entry with optional keyfile and password."""

    def __init__(self, parent_frame, index, on_remove=None):
        self.frame = StyledFrame(parent_frame, elevated=True)
        self.frame.pack(fill=tk.X, pady=(0, Theme.SPACE_SM))

        container = tk.Frame(self.frame, bg=Theme.BG_ELEVATED)
        container.pack(fill=tk.BOTH, expand=True, padx=Theme.SPACE_MD, pady=Theme.SPACE_MD)

        header_frame = tk.Frame(container, bg=Theme.BG_ELEVATED)
        header_frame.pack(fill=tk.X, pady=(0, Theme.SPACE_SM))

        title_label = StyledLabel(header_frame, text=f"Decoy Vault #{index + 1}", variant="h3")
        title_label.configure(bg=Theme.BG_ELEVATED)
        title_label.pack(side=tk.LEFT)

        if on_remove:
            remove_btn = StyledButton(
                header_frame,
                text="✕",
                command=lambda: on_remove(self),
                variant="danger",
                width=32,
                height=32
            )
            remove_btn.pack(side=tk.RIGHT)

        self.file_selector = FileSelector(container, label="Decoy File or Folder", allow_folder=True)
        self.file_selector.configure(bg=Theme.BG_ELEVATED)
        for child in self.file_selector.winfo_children():
            try:
                child.configure(bg=Theme.BG_ELEVATED)
            except Exception:
                pass
        self.file_selector.pack(fill=tk.X, pady=(0, Theme.SPACE_SM))

        self.keyfile_selector = FileSelector(container, label="Decoy Keyfile (Optional)", allow_clear=True)
        self.keyfile_selector.configure(bg=Theme.BG_ELEVATED)
        for child in self.keyfile_selector.winfo_children():
            try:
                child.configure(bg=Theme.BG_ELEVATED)
            except Exception:
                pass
        self.keyfile_selector.pack(fill=tk.X, pady=(0, Theme.SPACE_SM))

        self.password_field = PasswordField(container, show_confirm=False, label="Decoy Password")
        self.password_field.configure(bg=Theme.BG_ELEVATED)
        for child in self.password_field.winfo_children():
            try:
                child.configure(bg=Theme.BG_ELEVATED)
            except Exception:
                pass
        self.password_field.pack(fill=tk.X)

    def get_spec(self):
        path = self.file_selector.get_path()
        password = self.password_field.get_password()
        keyfile = self.keyfile_selector.get_path()
        if not path or not password:
            return None
        return {"path": path, "password": password, "keyfile_path": keyfile}


# ═══════════════════════════════════════════════════════════════════════
# MAIN APPLICATION (GUI)
# ═══════════════════════════════════════════════════════════════════════

class HoneyCryptApp:
    """Main HoneyCrypt v1.1 application class."""

    def __init__(self, root):
        self.root = root
        self.root.title("HoneyCrypt v1.1 (Zero-Leak Vault)")
        self.root.configure(bg=Theme.BG_PRIMARY)

        window_width = 940
        window_height = 760
        screen_width = root.winfo_screenwidth()
        screen_height = root.winfo_screenheight()
        x = (screen_width - window_width) // 2
        y = (screen_height - window_height) // 2
        self.root.geometry(f"{window_width}x{window_height}+{x}+{y}")
        self.root.minsize(840, 640)

        self.setup_ui()

        self.root.attributes('-alpha', 0.0)
        self.animate_window_fade_in()

    def animate_window_fade_in(self):
        alpha = self.root.attributes('-alpha')
        if alpha < 1.0:
            alpha = min(1.0, alpha + 0.08)
            self.root.attributes('-alpha', alpha)
            self.root.after(15, self.animate_window_fade_in)

    @staticmethod
    def _style_elevated_children(widget):
        widget.configure(bg=Theme.BG_ELEVATED)
        for child in widget.winfo_children():
            try:
                child.configure(bg=Theme.BG_ELEVATED)
            except Exception:
                pass

    def _create_scrollable_tab(self, tab_name):
        tab = tk.Frame(self.tab_content, bg=Theme.BG_ELEVATED)
        self.tabs[tab_name] = tab

        canvas = tk.Canvas(tab, bg=Theme.BG_ELEVATED, highlightthickness=0)
        scrollbar = tk.Scrollbar(tab, orient="vertical", command=canvas.yview, bg=Theme.BG_ELEVATED)
        scrollable = tk.Frame(canvas, bg=Theme.BG_ELEVATED)

        scrollable.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas_window = canvas.create_window((0, 0), window=scrollable, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(canvas_window, width=e.width))
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        return scrollable

    def setup_ui(self):
        header = tk.Frame(self.root, bg=Theme.BG_PRIMARY, height=80)
        header.pack(fill=tk.X, padx=Theme.SPACE_LG, pady=(Theme.SPACE_LG, 0))
        header.pack_propagate(False)

        title = StyledLabel(header, text="HoneyCrypt", variant="h1")
        title.configure(bg=Theme.BG_PRIMARY)
        title.pack(side=tk.LEFT, pady=Theme.SPACE_MD)

        subtitle = StyledLabel(header, text="v1.1 · Zero-Leak Plausible Deniability Vault (v0x04)", variant="caption")
        subtitle.configure(bg=Theme.BG_PRIMARY, fg=Theme.TEXT_SECONDARY)
        subtitle.pack(side=tk.LEFT, padx=(Theme.SPACE_MD, 0), pady=Theme.SPACE_MD)

        content_frame = tk.Frame(self.root, bg=Theme.BG_PRIMARY)
        content_frame.pack(fill=tk.BOTH, expand=True, padx=Theme.SPACE_LG, pady=Theme.SPACE_MD)

        self.tab_container = StyledFrame(content_frame, elevated=True)
        self.tab_container.pack(fill=tk.BOTH, expand=True)

        tab_button_frame = tk.Frame(self.tab_container, bg=Theme.BG_ELEVATED, height=50)
        tab_button_frame.pack(fill=tk.X)
        tab_button_frame.pack_propagate(False)

        self.current_tab = None
        self.tabs = {}

        tab_btn_container = tk.Frame(tab_button_frame, bg=Theme.BG_ELEVATED)
        tab_btn_container.pack(fill=tk.X, padx=Theme.SPACE_MD, pady=Theme.SPACE_SM)

        self.tab_buttons = {}
        for tab_name in ["Standard", "Multi-Decoy", "Decrypt"]:
            btn = StyledButton(
                tab_btn_container,
                text=tab_name,
                command=lambda name=tab_name: self.switch_tab(name),
                variant="secondary",
                width=140,
                height=36
            )
            btn.pack(side=tk.LEFT, padx=(0, Theme.SPACE_XS))
            self.tab_buttons[tab_name] = btn

        self.tab_content = tk.Frame(self.tab_container, bg=Theme.BG_ELEVATED)
        self.tab_content.pack(fill=tk.BOTH, expand=True, padx=Theme.SPACE_LG, pady=Theme.SPACE_MD)

        self.create_standard_tab()
        self.create_multi_decoy_tab()
        self.create_decrypt_tab()

        footer = tk.Frame(self.root, bg=Theme.BG_PRIMARY)
        footer.pack(fill=tk.X, padx=Theme.SPACE_LG, pady=(0, Theme.SPACE_LG))

        self.progress_bar = StyledProgressBar(footer, width=880, height=4)
        self.progress_bar.pack(fill=tk.X, pady=(0, Theme.SPACE_SM))

        self.status_label = StyledLabel(footer, text="Ready", variant="caption")
        self.status_label.configure(bg=Theme.BG_PRIMARY)
        self.status_label.pack()

        self.switch_tab("Standard")

    def switch_tab(self, tab_name):
        if self.current_tab == tab_name:
            return
        for frame in self.tabs.values():
            frame.pack_forget()
        if tab_name in self.tabs:
            self.tabs[tab_name].pack(fill=tk.BOTH, expand=True)
            self.current_tab = tab_name
            for name, btn in self.tab_buttons.items():
                btn.variant = "primary" if name == tab_name else "secondary"
                btn.draw()

    def _build_advanced_options_cards(self, scrollable, prefix):
        """Shared Self-Destruct, Padding, Carrier Disguise, and Format cards."""
        # Self-Destruct card
        sd_card = StyledCard(scrollable, title="Self-Destruct (Optional)")
        sd_card.pack(fill=tk.X, pady=(0, Theme.SPACE_MD))

        warning_label = StyledLabel(
            sd_card.content,
            text="⚠️ Entering this password runs a best-effort overwrite-and-unlink (1 random pass + 1 zero pass). SSD wear-leveling, journals, VSS snapshots, and backups cannot be erased by software.",
            variant="caption"
        )
        warning_label.configure(bg=Theme.BG_ELEVATED, fg="#ff6b6b", wraplength=700, justify=tk.LEFT)
        warning_label.pack(anchor=tk.W, pady=(0, Theme.SPACE_SM))

        sd_var = tk.BooleanVar(value=False)
        sd_container = tk.Frame(sd_card.content, bg=Theme.BG_ELEVATED)

        def toggle_sd():
            if sd_var.get():
                sd_container.pack(fill=tk.X, pady=(Theme.SPACE_SM, 0))
            else:
                sd_container.pack_forget()

        sd_check = tk.Checkbutton(
            sd_card.content,
            text="Enable hidden self-destruct slot",
            variable=sd_var,
            bg=Theme.BG_ELEVATED,
            fg=Theme.TEXT_PRIMARY,
            selectcolor=Theme.BG_ELEVATED,
            activebackground=Theme.BG_ELEVATED,
            activeforeground=Theme.TEXT_PRIMARY,
            font=Theme.FONT_BODY,
            command=toggle_sd
        )
        sd_check.pack(anchor=tk.W, pady=(0, Theme.SPACE_SM))

        sd_password = PasswordField(sd_container, show_confirm=True, label="Self-destruct password")
        self._style_elevated_children(sd_password)
        sd_password.pack(fill=tk.X, pady=(0, Theme.SPACE_SM))

        sd_keyfile = FileSelector(sd_container, label="Self-destruct Keyfile (Optional)", allow_clear=True)
        self._style_elevated_children(sd_keyfile)
        sd_keyfile.pack(fill=tk.X)

        # Padding card
        padding_card = StyledCard(scrollable, title="Padding & Size Obfuscation (Optional)")
        padding_card.pack(fill=tk.X, pady=(0, Theme.SPACE_MD))

        padding_var = tk.BooleanVar(value=False)
        padding_container = tk.Frame(padding_card.content, bg=Theme.BG_ELEVATED)

        def toggle_pad():
            if padding_var.get():
                padding_container.pack(fill=tk.X, pady=(Theme.SPACE_SM, 0))
            else:
                padding_container.pack_forget()

        padding_check = tk.Checkbutton(
            padding_card.content,
            text="Pad container to target size (MB)",
            variable=padding_var,
            bg=Theme.BG_ELEVATED,
            fg=Theme.TEXT_PRIMARY,
            selectcolor=Theme.BG_ELEVATED,
            activebackground=Theme.BG_ELEVATED,
            activeforeground=Theme.TEXT_PRIMARY,
            font=Theme.FONT_BODY,
            command=toggle_pad
        )
        padding_check.pack(anchor=tk.W, pady=(0, Theme.SPACE_SM))

        padding_input_frame = tk.Frame(padding_container, bg=Theme.BG_ELEVATED)
        padding_input_frame.pack(fill=tk.X)
        padding_label = StyledLabel(padding_input_frame, text="Target final size:", variant="caption")
        padding_label.configure(bg=Theme.BG_ELEVATED)
        padding_label.pack(side=tk.LEFT, padx=(0, Theme.SPACE_SM))

        padding_entry = StyledEntry(padding_input_frame, placeholder="0", width=10)
        padding_entry.pack(side=tk.LEFT, padx=(0, Theme.SPACE_XS))

        mb_label = StyledLabel(padding_input_frame, text="MB", variant="caption")
        mb_label.configure(bg=Theme.BG_ELEVATED)
        mb_label.pack(side=tk.LEFT)

        # Carrier Container card
        carrier_card = StyledCard(scrollable, title="Carrier File Container (Optional Appended Mode)")
        carrier_card.pack(fill=tk.X, pady=(0, Theme.SPACE_MD))

        carrier_info = StyledLabel(
            carrier_card.content,
            text="Appends the encrypted vault after a benign file (e.g. .png, .jpg, .mp4, .pdf) with zero plaintext markers. Not format-aware steganography: comparing against an original copy of the carrier reveals the appended bytes, though not which password is real.",
            variant="caption"
        )
        carrier_info.configure(bg=Theme.BG_ELEVATED, fg=Theme.TEXT_SECONDARY, wraplength=700, justify=tk.LEFT)
        carrier_info.pack(anchor=tk.W, pady=(0, Theme.SPACE_SM))

        carrier_selector = FileSelector(carrier_card.content, label="Select Carrier File (Optional)", allow_clear=True)
        self._style_elevated_children(carrier_selector)
        carrier_selector.pack(fill=tk.X)

        setattr(self, f"{prefix}_sd_var", sd_var)
        setattr(self, f"{prefix}_sd_password", sd_password)
        setattr(self, f"{prefix}_sd_keyfile", sd_keyfile)
        setattr(self, f"{prefix}_padding_var", padding_var)
        setattr(self, f"{prefix}_padding_entry", padding_entry)
        setattr(self, f"{prefix}_carrier", carrier_selector)

    def create_standard_tab(self):
        scrollable = self._create_scrollable_tab("Standard")

        real_card = StyledCard(scrollable, title="Real File or Folder")
        real_card.pack(fill=tk.X, pady=(0, Theme.SPACE_MD))
        self.std_real_file = FileSelector(real_card.content, label="Select file or folder to protect", allow_folder=True)
        self._style_elevated_children(self.std_real_file)
        self.std_real_file.pack(fill=tk.X)

        fake_card = StyledCard(scrollable, title="Decoy File or Folder")
        fake_card.pack(fill=tk.X, pady=(0, Theme.SPACE_MD))
        self.std_fake_file = FileSelector(fake_card.content, label="Select decoy file or folder", allow_folder=True)
        self._style_elevated_children(self.std_fake_file)
        self.std_fake_file.pack(fill=tk.X)

        pass_card = StyledCard(scrollable, title="Real Password & Keyfile")
        pass_card.pack(fill=tk.X, pady=(0, Theme.SPACE_MD))
        self.std_password = PasswordField(pass_card.content, show_confirm=True)
        self._style_elevated_children(self.std_password)
        self.std_password.pack(fill=tk.X, pady=(0, Theme.SPACE_SM))

        self.std_keyfile = FileSelector(pass_card.content, label="Real Keyfile (Optional 2FA file)", allow_clear=True)
        self._style_elevated_children(self.std_keyfile)
        self.std_keyfile.pack(fill=tk.X)

        self._build_advanced_options_cards(scrollable, "std")

        encrypt_btn = StyledButton(
            scrollable,
            text="Encrypt Vault (v0x04)",
            command=self.encrypt_standard,
            variant="primary",
            width=220,
            height=48
        )
        encrypt_btn.pack(pady=Theme.SPACE_MD)

    def create_multi_decoy_tab(self):
        scrollable = self._create_scrollable_tab("Multi-Decoy")

        real_card = StyledCard(scrollable, title="Real File or Folder")
        real_card.pack(fill=tk.X, pady=(0, Theme.SPACE_MD))
        self.multi_real_file = FileSelector(real_card.content, label="Select file or folder to protect", allow_folder=True)
        self._style_elevated_children(self.multi_real_file)
        self.multi_real_file.pack(fill=tk.X)

        pass_card = StyledCard(scrollable, title="Real Password & Keyfile")
        pass_card.pack(fill=tk.X, pady=(0, Theme.SPACE_MD))
        self.multi_password = PasswordField(pass_card.content, show_confirm=True)
        self._style_elevated_children(self.multi_password)
        self.multi_password.pack(fill=tk.X, pady=(0, Theme.SPACE_SM))

        self.multi_keyfile = FileSelector(pass_card.content, label="Real Keyfile (Optional 2FA file)", allow_clear=True)
        self._style_elevated_children(self.multi_keyfile)
        self.multi_keyfile.pack(fill=tk.X)

        decoy_card = StyledCard(scrollable, title="Decoy Files / Folders (Up to 6 with Self-Destruct, 7 without)")
        decoy_card.pack(fill=tk.X, pady=(0, Theme.SPACE_MD))

        self.decoy_entries = []
        self.decoy_container = tk.Frame(decoy_card.content, bg=Theme.BG_ELEVATED)
        self.decoy_container.pack(fill=tk.X, pady=(0, Theme.SPACE_SM))

        add_decoy_btn = StyledButton(
            decoy_card.content,
            text="+ Add Decoy Vault",
            command=self.add_decoy_entry,
            variant="secondary",
            width=190,
            height=40
        )
        add_decoy_btn.pack()

        self._build_advanced_options_cards(scrollable, "multi")

        encrypt_btn = StyledButton(
            scrollable,
            text="Encrypt Multi-Vault (v0x04)",
            command=self.encrypt_multi,
            variant="primary",
            width=240,
            height=48
        )
        encrypt_btn.pack(pady=Theme.SPACE_MD)

    def create_decrypt_tab(self):
        scrollable = self._create_scrollable_tab("Decrypt")

        file_card = StyledCard(scrollable, title="Encrypted Vault or Carrier File")
        file_card.pack(fill=tk.X, pady=(0, Theme.SPACE_MD))
        self.decrypt_file = FileSelector(file_card.content, label="Select .hcrypt vault or carrier file (.png/.mp4/.pdf/etc.)")
        self._style_elevated_children(self.decrypt_file)
        self.decrypt_file.pack(fill=tk.X)

        pass_card = StyledCard(scrollable, title="Credentials (v0x04 Vault & Carrier Disguise)")
        pass_card.pack(fill=tk.X, pady=(0, Theme.SPACE_MD))
        self.decrypt_password = PasswordField(pass_card.content, show_confirm=False, label="Enter password")
        self._style_elevated_children(self.decrypt_password)
        self.decrypt_password.pack(fill=tk.X, pady=(0, Theme.SPACE_SM))

        self.decrypt_keyfile = FileSelector(pass_card.content, label="Keyfile (Optional — only if slot uses a keyfile)", allow_clear=True)
        self._style_elevated_children(self.decrypt_keyfile)
        self.decrypt_keyfile.pack(fill=tk.X)

        decrypt_btn = StyledButton(
            scrollable,
            text="Decrypt Vault",
            command=self.decrypt_file_action,
            variant="success",
            width=200,
            height=48
        )
        decrypt_btn.pack(pady=Theme.SPACE_MD)

    def add_decoy_entry(self):
        if len(self.decoy_entries) >= V4_MAX_SLOTS - 1:
            self.show_error(f"Maximum {V4_MAX_SLOTS - 1} decoy slots allowed in v0x04")
            return
        entry = DecoyFileEntry(self.decoy_container, len(self.decoy_entries), self.remove_decoy_entry)
        real_kf = self.multi_keyfile.get_path()
        if real_kf:
            entry.keyfile_selector._set_selected(real_kf)
        self.decoy_entries.append(entry)

    def remove_decoy_entry(self, entry):
        if entry in self.decoy_entries:
            self.decoy_entries.remove(entry)
            entry.frame.destroy()

    def update_progress(self, message, value):
        self.root.after(0, lambda: self._apply_progress(message, value))

    def _apply_progress(self, message, value):
        self.progress_bar.set_progress(value)
        self.status_label.configure(text=message)
        self.root.update_idletasks()

    def show_error(self, message):
        modal = StyledModal(self.root, title="Error", message=message, icon="⚠️", buttons=[("OK", lambda: modal.ok(), "primary")])
        modal.wait_window()

    def show_success(self, message):
        modal = StyledModal(self.root, title="Success", message=message, icon="✓", buttons=[("OK", lambda: modal.ok(), "success")])
        modal.wait_window()

    def show_question(self, title, message, on_yes, on_no):
        modal = StyledModal(
            self.root,
            title=title,
            message=message,
            icon="?",
            buttons=[
                ("Yes", lambda: (on_yes(), modal.destroy()), "primary"),
                ("No", lambda: (on_no(), modal.destroy()), "secondary"),
            ]
        )
        modal.wait_window()

    def _read_sd_and_padding(self, prefix, main_password):
        sd_var = getattr(self, f"{prefix}_sd_var")
        sd_pw_field = getattr(self, f"{prefix}_sd_password")
        sd_kf_selector = getattr(self, f"{prefix}_sd_keyfile")
        pad_var = getattr(self, f"{prefix}_padding_var")
        pad_entry = getattr(self, f"{prefix}_padding_entry")
        carrier_selector = getattr(self, f"{prefix}_carrier")

        sd_password = None
        sd_keyfile = None
        if sd_var.get():
            valid_sd, msg_sd = sd_pw_field.validate()
            if not valid_sd:
                return None, None, 0.0, None, f"Self-destruct password: {msg_sd}"
            sd_password = sd_pw_field.get_password()
            sd_keyfile = sd_kf_selector.get_path()
            if sd_password == main_password and not sd_keyfile:
                return None, None, 0.0, None, "Self-destruct credential must differ from main password"

        padding_mb = 0.0
        if pad_var.get():
            try:
                padding_mb = float(pad_entry.get() or "0")
                if padding_mb < 0:
                    return None, None, 0.0, None, "Padding size must be positive"
            except ValueError:
                return None, None, 0.0, None, "Invalid padding size"

        carrier_path = carrier_selector.get_path()
        return sd_password, sd_keyfile, padding_mb, carrier_path, None

    def _confirm_overwrite_modal(self, target_path):
        """Ask the user explicitly before permitting overwrite of an existing destination."""
        confirmed = {"yes": False}
        modal = StyledModal(
            self.root,
            title="Confirm Overwrite",
            message=f"Destination already exists:\n{target_path}\n\nOverwrite this file?",
            icon="⚠️",
            buttons=[
                ("Overwrite", lambda: (confirmed.__setitem__("yes", True), modal.destroy()), "danger"),
                ("Cancel", lambda: modal.destroy(), "secondary"),
            ]
        )
        modal.wait_window()
        return confirmed["yes"]

    def _ask_output_path_with_confirm(self, carrier_path):
        if carrier_path:
            ext = os.path.splitext(carrier_path)[1] or ".bin"
            chosen = filedialog.asksaveasfilename(
                defaultextension=ext,
                initialfile=f"disguised_{os.path.basename(carrier_path)}",
                confirmoverwrite=False,
                filetypes=[(f"Carrier ({ext})", f"*{ext}"), ("All files", "*.*")]
            )
        else:
            chosen = filedialog.asksaveasfilename(
                defaultextension=".hcrypt",
                confirmoverwrite=False,
                filetypes=[("HoneyCrypt Vault", "*.hcrypt"), ("All files", "*.*")]
            )
        if not chosen:
            return None, False
        if os.path.exists(chosen) or os.path.islink(chosen):
            if not self._confirm_overwrite_modal(chosen):
                return None, False
            return chosen, True
        return chosen, False

    def encrypt_standard(self):
        real_path = self.std_real_file.get_path()
        fake_path = self.std_fake_file.get_path()
        if not real_path or not fake_path:
            self.show_error("Please select both real and decoy files/folders")
            return

        valid, msg = self.std_password.validate()
        if not valid:
            self.show_error(msg)
            return
        password = self.std_password.get_password()
        real_keyfile = self.std_keyfile.get_path()

        sd_pw, sd_kf, padding_mb, carrier_path, err = self._read_sd_and_padding("std", password)
        if err:
            self.show_error(err)
            return

        output_path, allow_overwrite = self._ask_output_path_with_confirm(carrier_path)
        if not output_path:
            return

        def worker():
            try:
                res = EncryptionService.encrypt_v4_standard(
                    real_path,
                    fake_path,
                    password,
                    output_path,
                    real_keyfile_path=real_keyfile,
                    padding_target_mb=padding_mb,
                    selfdestruct_password=sd_pw,
                    selfdestruct_keyfile_path=sd_kf,
                    carrier_path=carrier_path,
                    progress_callback=self.update_progress,
                    allow_overwrite=allow_overwrite,
                )
                self.update_progress("Complete", 100)

                def on_done():
                    final_mb = res["final_size"] / (1024 * 1024)
                    kf_note = (
                        "\nBoth decoy passwords also require the same 2FA keyfile (plausible deniability)."
                        if real_keyfile
                        else ""
                    )
                    info = (
                        f"v0x04 Zero-Leak Vault created!\n"
                        f"Final size: {final_mb:.2f} MB"
                        f"{' (appended to carrier)' if res['carrier_used'] else ''}\n\n"
                        f"Two CSPRNG decoy passwords were generated:\n"
                        f"  Decoy 1: {res['fake_password_1']}\n"
                        f"  Decoy 2: {res['fake_password_2']}\n\n"
                        f"Save these decoy passwords for plausible deniability.{kf_note}\n\n"
                        f"Best-effort overwrite and delete original source files? (Folders stay intact; cannot erase SSD blocks, journals, snapshots, or backups)"
                    )

                    def on_yes():
                        self._wipe_source_files_with_report([real_path, fake_path], output_path)

                    def on_no():
                        self.show_success("Vault encrypted successfully.")

                    self.show_question("Encryption Complete", info, on_yes, on_no)
                    self.update_progress("Ready", 0)

                self.root.after(0, on_done)
            except Exception as exc:
                self.root.after(0, lambda: self.show_error(f"Encryption failed: {exc}"))
                self.update_progress("Error", 0)

        threading.Thread(target=worker, daemon=True).start()

    def encrypt_multi(self):
        real_path = self.multi_real_file.get_path()
        if not real_path:
            self.show_error("Please select a real file or folder")
            return

        valid, msg = self.multi_password.validate()
        if not valid:
            self.show_error(msg)
            return

        decoy_specs = []
        for entry in self.decoy_entries:
            sp = entry.get_spec()
            if sp:
                decoy_specs.append(sp)
        if not decoy_specs:
            self.show_error("Please add at least one decoy vault with file/folder and password")
            return

        password = self.multi_password.get_password()
        real_keyfile = self.multi_keyfile.get_path()
        if real_keyfile:
            for idx, sp in enumerate(decoy_specs, 1):
                if not sp.get("keyfile_path"):
                    self.show_error(
                        f"Real Keyfile (2FA) is enabled, so Decoy Vault #{idx} must also use a 2FA keyfile "
                        "(otherwise unlocking the decoy without 2FA reveals it)."
                    )
                    return
        sd_pw, sd_kf, padding_mb, carrier_path, err = self._read_sd_and_padding("multi", password)
        if err:
            self.show_error(err)
            return

        if 1 + len(decoy_specs) + (1 if sd_pw else 0) > V4_MAX_SLOTS:
            self.show_error(f"Total slots cannot exceed {V4_MAX_SLOTS} (1 real + decoys + self-destruct)")
            return

        output_path, allow_overwrite = self._ask_output_path_with_confirm(carrier_path)
        if not output_path:
            return

        specs = [{"path": real_path, "password": password, "keyfile_path": real_keyfile}] + decoy_specs

        def worker():
            try:
                res = EncryptionService.encrypt_v4_container(
                    output_path=output_path,
                    payload_specs=specs,
                    padding_target_mb=padding_mb,
                    selfdestruct_password=sd_pw,
                    selfdestruct_keyfile_path=sd_kf,
                    carrier_path=carrier_path,
                    progress_callback=self.update_progress,
                    allow_overwrite=allow_overwrite,
                )
                self.update_progress("Complete", 100)

                def on_done():
                    final_mb = res["final_size"] / (1024 * 1024)
                    msg_text = (
                        f"v0x04 Multi-Vault created ({len(specs)} active slots, 8 indistinguishable slots total)!\n"
                        f"Final size: {final_mb:.2f} MB"
                        f"{' (appended to carrier)' if res['carrier_used'] else ''}\n\n"
                        f"Best-effort overwrite and delete original source files? (Folders stay intact; cannot erase SSD blocks, journals, snapshots, or backups)"
                    )

                    def on_yes():
                        self._wipe_source_files_with_report([s["path"] for s in specs], output_path)

                    def on_no():
                        self.show_success("Multi-vault encrypted successfully.")

                    self.show_question("Encryption Complete", msg_text, on_yes, on_no)
                    self.update_progress("Ready", 0)

                self.root.after(0, on_done)
            except Exception as exc:
                self.root.after(0, lambda: self.show_error(f"Encryption failed: {exc}"))
                self.update_progress("Error", 0)

        threading.Thread(target=worker, daemon=True).start()

    def _wipe_source_files_with_report(self, paths, output_path):
        succeeded, failed = CryptoEngine.wipe_source_files_checked(paths, output_path)
        if failed:
            failed_list = "\n  - ".join(failed)
            self.show_error(
                f"Vault created, but best-effort source deletion failed for {len(failed)} file(s) "
                f"({len(succeeded)} succeeded):\n  - {failed_list}\n\nFailed files may still remain on disk."
            )
        elif not succeeded:
            self.show_success("Vault created. No source files were removed (folders are left intact).")
        else:
            self.show_success(
                f"Vault created and {len(succeeded)} source file(s) overwritten and unlinked "
                "(best-effort; SSD wear-leveling, journals, snapshots, and backups may retain prior copies)."
            )

    def decrypt_file_action(self):
        file_path = self.decrypt_file.get_path()
        password = self.decrypt_password.get_password()
        keyfile_path = self.decrypt_keyfile.get_path()

        if not file_path or not password:
            self.show_error("Please select a file and enter a password")
            return

        overwrite_state = {"allowed": False}

        def ui_output_resolver(slot_meta):
            result_holder = {"path": None}
            done_evt = threading.Event()

            def prompt_on_main():
                if slot_meta.get("is_archive"):
                    chosen = filedialog.askdirectory(title="Select Parent Folder for Extracted Vault")
                    if chosen:
                        result_holder["path"] = _unique_nonexistent_path(
                            chosen, slot_meta.get("filename", "vault"), is_archive=True
                        )
                        overwrite_state["allowed"] = False
                else:
                    suggested = slot_meta.get("filename") or "decrypted.bin"
                    ext = os.path.splitext(suggested)[1] or ".bin"
                    chosen = filedialog.asksaveasfilename(
                        initialfile=suggested,
                        defaultextension=ext,
                        confirmoverwrite=False,
                        filetypes=[("All files", "*.*")]
                    )
                    if chosen:
                        if os.path.exists(chosen) or os.path.islink(chosen):
                            if self._confirm_overwrite_modal(chosen):
                                result_holder["path"] = chosen
                                overwrite_state["allowed"] = True
                        else:
                            result_holder["path"] = chosen
                            overwrite_state["allowed"] = False
                done_evt.set()

            self.root.after(0, prompt_on_main)
            done_evt.wait()
            return result_holder["path"]

        def worker():
            try:
                res = DecryptionService.decrypt_any_file(
                    file_path,
                    password,
                    output_resolver=ui_output_resolver,
                    keyfile_path=keyfile_path,
                    progress_callback=self.update_progress,
                    allow_overwrite=lambda _meta: overwrite_state["allowed"],
                )

                if res is None:
                    self.root.after(0, lambda: self.show_error("Invalid password, wrong keyfile, or corrupted file"))
                    self.update_progress("Error", 0)
                    return

                if res.get("status") == "wiped":
                    self.root.after(0, lambda: self.show_success(
                        "Self-destruct completed (best-effort; SSD wear-leveling, journals, snapshots, or backups may retain data)."
                    ))
                    self.update_progress("Ready", 0)
                    return

                if res.get("status") == "wipe_failed":
                    self.root.after(0, lambda: self.show_error("Decryption denied: file could not be removed from disk"))
                    self.update_progress("Error", 0)
                    return

                if res.get("status") == "cancelled":
                    self.update_progress("Ready", 0)
                    return

                self.update_progress("Complete", 100)
                kind = "Folder vault extracted" if res.get("is_archive") else "File decrypted"
                ver = res.get("format_version", "0x04")
                carrier_note = " (from carrier container)" if res.get("carrier_detected") else ""
                self.root.after(0, lambda: self.show_success(
                    f"{kind} successfully!\nFormat: v{ver}{carrier_note}\nSaved to: {res.get('output_path')}"
                ))
                self.update_progress("Ready", 0)
            except Exception as exc:
                self.root.after(0, lambda: self.show_error(f"Decryption failed: {exc}"))
                self.update_progress("Error", 0)

        threading.Thread(target=worker, daemon=True).start()


# ═══════════════════════════════════════════════════════════════════════
# CLI & ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════

def _unique_nonexistent_path(base_dir, desired_name, is_archive=False):
    """Return a guaranteed non-existent path inside `base_dir` for safe CLI defaults."""
    if is_archive:
        stem = os.path.splitext(desired_name)[0] or "extracted_vault"
        candidate = os.path.join(base_dir, stem)
        idx = 1
        while os.path.exists(candidate) or os.path.islink(candidate):
            candidate = os.path.join(base_dir, f"{stem}_{idx}")
            idx += 1
        return candidate

    candidate = os.path.join(base_dir, desired_name)
    if not (os.path.exists(candidate) or os.path.islink(candidate)):
        return candidate
    stem, ext = os.path.splitext(desired_name)
    idx = 1
    while True:
        candidate = os.path.join(base_dir, f"{stem}_{idx}{ext}")
        if not (os.path.exists(candidate) or os.path.islink(candidate)):
            return candidate
        idx += 1


def run_cli(args):
    if args.max_size_mb is not None:
        if args.max_size_mb <= 0 or args.max_size_mb > (V4_MAX_PLAIN_BYTES / (1024 * 1024)):
            print(
                f"Error: --max-size-mb must be between 0 (exclusive) and {int(V4_MAX_PLAIN_BYTES // (1024 * 1024))} MB.",
                file=sys.stderr,
            )
            sys.exit(1)

    if args.decrypt:
        in_path = os.path.normpath(args.decrypt)
        if not os.path.isfile(in_path):
            print(f"Error: File not found: {in_path}", file=sys.stderr)
            sys.exit(1)
        pw = getpass.getpass("Password: ")

        def cli_resolver(slot_meta):
            if args.output:
                return args.output
            out_dir = os.path.dirname(os.path.abspath(in_path))
            if slot_meta.get("is_archive"):
                return _unique_nonexistent_path(
                    out_dir, slot_meta.get("filename", "vault"), is_archive=True
                )
            suggested = slot_meta.get("filename") or "decrypted.bin"
            return _unique_nonexistent_path(out_dir, suggested, is_archive=False)

        try:
            max_plain = (
                int(args.max_size_mb * 1024 * 1024)
                if args.max_size_mb is not None
                else V4_DEFAULT_MAX_STREAM_BYTES
            )
            res = DecryptionService.decrypt_any_file(
                in_path,
                pw,
                output_resolver=cli_resolver,
                keyfile_path=args.keyfile,
                allow_overwrite=args.overwrite,
                max_plain_bytes=max_plain,
            )
        except (ValueError, FileExistsError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)
        if res is None:
            print("Error: Invalid password, wrong keyfile, or corrupted file.", file=sys.stderr)
            sys.exit(1)
        status = res.get("status")
        if status == "wipe_failed":
            print("Error: Self-destruct triggered, but best-effort file removal failed.", file=sys.stderr)
            sys.exit(1)
        if status == "wiped":
            print(
                "[OK] Self-destruct completed: vault overwritten and unlinked "
                "(best-effort; SSD wear-leveling, journals, snapshots, and backups may retain prior data)."
            )
            return
        if status == "cancelled":
            return
        print(f"[OK] Decrypted ({res['format_version']}) -> {res['output_path']}")
        return

    if args.encrypt:
        real_p, fake_p = args.encrypt
        pw = getpass.getpass("Real password: ")
        out_p = args.output or _unique_nonexistent_path(
            os.path.dirname(os.path.abspath(real_p)) or ".",
            os.path.basename(os.path.normpath(real_p)) + ".hcrypt",
            is_archive=False,
        )
        try:
            res = EncryptionService.encrypt_v4_standard(
                real_p,
                fake_p,
                pw,
                out_p,
                real_keyfile_path=args.keyfile,
                padding_target_mb=args.padding,
                carrier_path=args.carrier,
                allow_overwrite=args.overwrite,
            )
        except (ValueError, FileExistsError, FileNotFoundError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)
        print(f"[OK] v0x04 vault written -> {out_p} ({res['final_size']} bytes)")
        print(f"     Decoy password 1: {res['fake_password_1']}")
        print(f"     Decoy password 2: {res['fake_password_2']}")
        return


def _prompt_existing_path(prompt_text, allow_empty=False, allow_dir=True):
    while True:
        raw = input(prompt_text).strip().strip('"').strip("'")
        if not raw and allow_empty:
            return None
        if not raw:
            print("Path cannot be empty.")
            continue
        expanded = os.path.expanduser(raw)
        if os.path.isfile(expanded) or (allow_dir and os.path.isdir(expanded)):
            return expanded
        print(f"Not found: {expanded}")


def run_interactive_terminal():
    """Interactive terminal fallback for headless Linux/macOS/SSH or systems without tkinter."""
    print("=" * 64)
    print("  HoneyCrypt v1.2 (v0x04 Zero-Leak Vault — Terminal Mode)")
    print("=" * 64)
    while True:
        print("\n1) Encrypt (Standard: Real + Decoy)")
        print("2) Decrypt (.hcrypt or Carrier)")
        print("3) Exit")
        try:
            choice = input("Select [1-3]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return

        if choice == "3" or choice.lower() in ("q", "quit", "exit"):
            return

        if choice == "1":
            real_p = _prompt_existing_path("Real file/folder path: ", allow_dir=True)
            fake_p = _prompt_existing_path("Decoy file/folder path: ", allow_dir=True)
            pw = getpass.getpass("Real password: ")
            confirm = getpass.getpass("Confirm password: ")
            if not pw or pw != confirm:
                print("Error: Password cannot be empty and must match confirmation.")
                continue
            kf_p = _prompt_existing_path("Optional 2FA keyfile (Enter to skip): ", allow_empty=True, allow_dir=False)
            carrier_p = _prompt_existing_path("Optional carrier file (Enter to skip): ", allow_empty=True, allow_dir=False)
            sd_pw = getpass.getpass("Optional self-destruct password (Enter to skip): ") or None
            default_out = _unique_nonexistent_path(
                os.path.dirname(os.path.abspath(real_p)) or ".",
                os.path.basename(os.path.normpath(real_p)) + ".hcrypt",
                is_archive=False,
            )
            out_raw = input(f"Output path [{default_out}]: ").strip().strip('"').strip("'")
            out_p = os.path.expanduser(out_raw) if out_raw else default_out
            try:
                res = EncryptionService.encrypt_v4_standard(
                    real_p,
                    fake_p,
                    pw,
                    out_p,
                    real_keyfile_path=kf_p,
                    selfdestruct_password=sd_pw,
                    carrier_path=carrier_p,
                    allow_overwrite=False,
                )
                print(f"\n[OK] v0x04 vault written -> {out_p} ({res['final_size']} bytes)")
                print(f"     Decoy password 1: {res['fake_password_1']}")
                print(f"     Decoy password 2: {res['fake_password_2']}")
                if kf_p:
                    print("     Note: Both decoy passwords also require your 2FA keyfile.")
            except Exception as exc:
                print(f"Error: Encryption failed: {exc}")

        elif choice == "2":
            in_p = _prompt_existing_path("Encrypted vault or carrier path: ", allow_dir=False)
            pw = getpass.getpass("Password: ")
            kf_p = _prompt_existing_path("Optional 2FA keyfile (Enter to skip): ", allow_empty=True, allow_dir=False)

            def term_resolver(slot_meta):
                out_dir = os.path.dirname(os.path.abspath(in_p)) or "."
                if slot_meta.get("is_archive"):
                    default_dest = _unique_nonexistent_path(
                        out_dir, slot_meta.get("filename", "vault"), is_archive=True
                    )
                    chosen = input(f"Extract folder to [{default_dest}]: ").strip().strip('"').strip("'")
                    return os.path.expanduser(chosen) if chosen else default_dest
                suggested = slot_meta.get("filename") or "decrypted.bin"
                default_dest = _unique_nonexistent_path(out_dir, suggested, is_archive=False)
                chosen = input(f"Save decrypted file to [{default_dest}]: ").strip().strip('"').strip("'")
                return os.path.expanduser(chosen) if chosen else default_dest

            try:
                res = DecryptionService.decrypt_any_file(
                    in_p, pw, output_resolver=term_resolver, keyfile_path=kf_p, allow_overwrite=False
                )
                if res is None:
                    print("Error: Invalid password, wrong keyfile, or corrupted file.")
                elif res.get("status") == "wipe_failed":
                    print("Error: Self-destruct triggered, but best-effort file removal failed.")
                elif res.get("status") == "wiped":
                    print(
                        "[OK] Self-destruct completed: vault overwritten and unlinked "
                        "(best-effort; SSD wear-leveling, journals, snapshots, and backups may retain prior data)."
                    )
                elif res.get("status") == "cancelled":
                    print("Cancelled.")
                else:
                    print(f"[OK] Decrypted ({res['format_version']}) -> {res['output_path']}")
            except Exception as exc:
                print(f"Error: Decryption failed: {exc}")
        else:
            print("Please enter 1, 2, or 3.")


def main():
    if len(sys.argv) > 1:
        parser = argparse.ArgumentParser(description="HoneyCrypt v1.2 (v0x04 Zero-Leak Vault)")
        parser.add_argument("--terminal", action="store_true", help="Run interactive terminal mode without GUI")
        parser.add_argument("--encrypt", nargs=2, metavar=("REAL", "DECOY"), help="Encrypt real + decoy file/folder")
        parser.add_argument("--decrypt", metavar="FILE", help="Decrypt .hcrypt or carrier file")
        parser.add_argument("--keyfile", metavar="KEYFILE", help="Optional keyfile path")
        parser.add_argument(
            "--carrier",
            metavar="CARRIER",
            help="Optional carrier file to append the encrypted container after (not format-aware steganography; comparing against the original carrier reveals the appended region)",
        )
        parser.add_argument("--padding", type=float, default=0.0, help="Target padded size in MB")
        parser.add_argument("--output", "-o", metavar="OUT", help="Output file or extraction directory")
        parser.add_argument(
            "--overwrite",
            action="store_true",
            help="Allow overwriting existing output files or merging/replacing colliding archive members",
        )
        parser.add_argument(
            "--max-size-mb",
            type=float,
            default=None,
            help="Override max output size limit in MB (default 2048 MB, max 16384 MB)",
        )
        args = parser.parse_args()
        if args.terminal and not (args.encrypt or args.decrypt):
            run_interactive_terminal()
            return
        run_cli(args)
        return

    headless_unix = sys.platform.startswith(("linux", "freebsd", "openbsd", "netbsd")) and not (
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    )
    if not HAS_TK or headless_unix:
        run_interactive_terminal()
        return

    try:
        root = tk.Tk()
    except Exception:
        run_interactive_terminal()
        return

    try:
        icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'app_icon.ico')
        if os.path.exists(icon_path):
            root.iconbitmap(icon_path)
    except Exception:
        pass
    HoneyCryptApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
