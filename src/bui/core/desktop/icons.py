"""Icon resolution and pure-SVG Qubes-colored badge generation."""

from __future__ import annotations

import base64
from pathlib import Path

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


def resolve_icon_file(icon_spec: str) -> Path | None:
    """Resolve a ``.desktop`` ``Icon=`` value to a concrete SVG/PNG file."""
    if not icon_spec or "\x00" in icon_spec:
        return None
    p = Path(icon_spec).expanduser()
    if p.is_absolute():
        if p.is_file() and p.suffix.lower() in (".svg", ".png"):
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
                if candidate.is_file():
                    return candidate
    return None


def generate_badged_icon(
    source_icon: str,
    entry_id: str,
    color: str,
    icons_dir: Path,
) -> Path | None:
    """Create a pure-SVG Qubes-colored badged copy of the application icon."""
    icon_file = resolve_icon_file(source_icon)
    if icon_file is None:
        return None

    try:
        if icon_file.stat().st_size > MAX_ICON_BYTES:
            return None
        raw_bytes = icon_file.read_bytes()
    except OSError:
        return None

    mime = "image/svg+xml" if icon_file.suffix.lower() == ".svg" else "image/png"
    b64 = base64.b64encode(raw_bytes).decode("ascii")
    hex_color = COLOR_HEX.get(color, COLOR_HEX["blue"])

    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">\n'
        f'  <rect x="2" y="2" width="60" height="60" rx="12" fill="none" stroke="{hex_color}" stroke-width="4"/>\n'
        f'  <image x="8" y="8" width="48" height="48" href="data:{mime};base64,{b64}"/>\n'
        f'  <circle cx="52" cy="52" r="9" fill="{hex_color}" stroke="#FFFFFF" stroke-width="2"/>\n'
        "</svg>\n"
    )

    from bui.core.fileutils import write_text_atomic_replace

    icons_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    out_path = icons_dir / f"{entry_id}.svg"
    write_text_atomic_replace(out_path, svg, 0o644, private_dir=False)
    return out_path
