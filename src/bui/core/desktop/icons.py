"""Icon resolution and pure-SVG Qubes-colored badge generation."""

from __future__ import annotations

import base64
import os
import re
import stat
import xml.etree.ElementTree as ET
from pathlib import Path

from bui.core.fileutils import verify_owned_dir_chain, write_text_atomic_replace
from bui.core.paths import get_icons_dir

BUI_ICONS_DIR = get_icons_dir()

# Qubes-inspired hex palette matching COMPARTMENT_COLORS
COLOR_HEX: dict[str, str] = {
    "blue": "#3B82F6",
    "green": "#22C55E",
    "yellow": "#EAB308",
    "orange": "#F97316",
    "red": "#EF4444",
    "purple": "#A855F7",
    "gray": "#6B7280",
    "black": "#111827",
}

MAX_ICON_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap for embedded SVG icon data
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

# Patterns forbidden in embedded SVG icons (XXE/billion-laughs, scripts, external fetches, #383).
_UNSAFE_SVG_TOKEN_RE = re.compile(
    r"<!\s*doctype\b"
    r"|<!\s*entity\b"
    r"|<\s*/?\s*script\b"
    r"|<\s*/?\s*foreignobject\b"
    r"|\bon[a-z]+\s*="
    r"|\b(?:xlink:)?href\s*=\s*['\"]?\s*(?:https?:|file:|ftp:|javascript:|vbscript:|//|data:\s*(?:text/html|image/svg\+xml))"
    r"|\bsrc\s*=\s*['\"]?\s*(?:https?:|file:|ftp:|javascript:|vbscript:|//)"
    r"|\burl\s*\(\s*['\"]?\s*(?:https?:|file:|ftp:|javascript:|vbscript:|//)",
    re.IGNORECASE,
)


def _is_safe_svg_bytes(raw_bytes: bytes) -> bool:
    """Validate an SVG payload against DTD/entity bombs, scripts, and external hrefs (#383)."""
    if not raw_bytes or b"\x00" in raw_bytes:
        return False
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if _UNSAFE_SVG_TOKEN_RE.search(text):
        return False
    if not re.search(r"<\s*(?:[a-zA-Z_][\w.-]*:)?svg\b", text, re.IGNORECASE):
        return False
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return False
    local_root = root.tag.rsplit("}", 1)[-1].lower()
    if local_root != "svg":
        return False
    # Double-check parsed attribute values after XML entity/whitespace decoding
    for elem in root.iter():
        tag_local = elem.tag.rsplit("}", 1)[-1].lower()
        if tag_local in ("script", "foreignobject"):
            return False
        for attr_name, attr_val in elem.attrib.items():
            attr_local = attr_name.rsplit("}", 1)[-1].lower()
            val_stripped = attr_val.strip().lower()
            if attr_local.startswith("on"):
                return False
            if attr_local in ("href", "src"):
                if val_stripped.startswith(
                    ("http:", "https:", "file:", "ftp:", "javascript:", "vbscript:", "//")
                ):
                    return False
                if val_stripped.startswith("data:") and (
                    "text/html" in val_stripped or "image/svg+xml" in val_stripped
                ):
                    return False
            if "url(" in val_stripped and any(
                scheme in val_stripped
                for scheme in ("http:", "https:", "file:", "ftp:", "javascript:", "vbscript:", "//")
            ):
                return False
    return True


def _read_validated_icon(icon_file: Path) -> tuple[str, bytes] | None:
    """Safely open, bound-read, and validate a PNG or SVG icon file without following symlinks (#383)."""
    ext = icon_file.suffix.lower()
    if ext not in (".svg", ".png"):
        return None

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(icon_file), flags)
    except OSError:
        return None

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        # Never copy private (e.g. 0600/0640) files into 0644 world-readable icon output (#383).
        if (st.st_mode & stat.S_IROTH) == 0:
            return None
        if st.st_size <= 0 or st.st_size > MAX_ICON_BYTES:
            return None

        chunks: list[bytes] = []
        total = 0
        limit = MAX_ICON_BYTES + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total == 0 or total > MAX_ICON_BYTES:
            return None
        raw_bytes = b"".join(chunks)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if ext == ".png":
        if not raw_bytes.startswith(_PNG_MAGIC):
            return None
        return "image/png", raw_bytes
    if not _is_safe_svg_bytes(raw_bytes):
        return None
    return "image/svg+xml", raw_bytes


def resolve_icon_file(icon_spec: str) -> Path | None:
    """Resolve a ``.desktop`` ``Icon=`` value to a concrete SVG/PNG file."""
    if not icon_spec or "\x00" in icon_spec:
        return None
    p = Path(icon_spec).expanduser()
    if p.is_absolute():
        if os.path.lexists(p) and not p.is_symlink() and p.is_file() and p.suffix.lower() in (".svg", ".png"):
            return p
        return None

    # Reject path separators or traversal components in relative icon names
    if "/" in icon_spec or "\\" in icon_spec or ".." in icon_spec:
        return None

    search_roots = [
        Path.home() / ".local" / "share" / "icons" / "hicolor",
        Path("/usr/share/icons/hicolor"),
        Path("/usr/share/pixmaps"),
    ]
    subdirs = ("scalable/apps", "256x256/apps", "128x128/apps", "64x64/apps", "48x48/apps", "")
    for root in search_roots:
        if not root.exists():
            continue
        for sub in subdirs:
            base = root / sub if sub else root
            if not base.exists():
                continue
            for ext in (".svg", ".png"):
                candidate = base / f"{icon_spec}{ext}"
                if os.path.lexists(candidate) and not candidate.is_symlink() and candidate.is_file():
                    return candidate
    return None


def generate_badged_icon(
    source_icon: str,
    entry_id: str,
    color: str,
    icons_dir: Path,
) -> Path | None:
    """Create a pure-SVG Qubes-colored badged copy of the application icon (#383)."""
    icon_file = resolve_icon_file(source_icon)
    if icon_file is None:
        return None

    validated = _read_validated_icon(icon_file)
    if validated is None:
        return None
    mime, raw_bytes = validated

    b64 = base64.b64encode(raw_bytes).decode("ascii")
    hex_color = COLOR_HEX.get(color, COLOR_HEX["blue"])

    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">\n'
        f'  <rect x="2" y="2" width="60" height="60" rx="12" fill="none" stroke="{hex_color}" stroke-width="4"/>\n'
        f'  <image x="8" y="8" width="48" height="48" href="data:{mime};base64,{b64}"/>\n'
        f'  <circle cx="52" cy="52" r="9" fill="{hex_color}" stroke="#FFFFFF" stroke-width="2"/>\n'
        "</svg>\n"
    )

    verify_owned_dir_chain(icons_dir, create_mode=0o755)
    out_path = icons_dir / f"{entry_id}.svg"
    write_text_atomic_replace(out_path, svg, 0o644, private_dir=False)
    return out_path
