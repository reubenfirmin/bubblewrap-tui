"""Freedesktop ``.desktop`` entry discovery, rewriting, icon badging, and management."""

from __future__ import annotations

import base64
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bui.core.compartments import (
    CompartmentError,
    load_compartment,
    save_compartment,
)

# Default user locations per XDG Base Directory Specification
BUI_APPLICATIONS_DIR = Path.home() / ".local" / "share" / "applications"
BUI_ICONS_DIR = Path.home() / ".local" / "share" / "icons" / "bui"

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

# Standard directories searched for host .desktop applications
DEFAULT_HOST_DESKTOP_DIRS: tuple[Path, ...] = (
    Path.home() / ".local" / "share" / "applications",
    Path.home() / ".local" / "share" / "flatpak" / "exports" / "share" / "applications",
    Path("/var/lib/flatpak/exports/share/applications"),
    Path("/usr/local/share/applications"),
    Path("/usr/share/applications"),
)

# Freedesktop Exec field codes: file/URL codes kept at end, metadata codes stripped
_FILE_URL_CODES = {"%f", "%F", "%u", "%U"}
_STRIPPED_CODES = {"%i", "%c", "%k", "%d", "%D", "%n", "%N", "%v", "%m"}

_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")


class DesktopEntryError(Exception):
    """Raised when reading, transforming, or managing a ``.desktop`` entry fails."""


@dataclass
class DesktopEntryInfo:
    """Summary of a host ``.desktop`` file."""

    desktop_id: str  # filename stem, e.g. "google-chrome"
    path: Path
    name: str
    exec_line: str
    icon: str = ""
    comment: str = ""
    categories: list[str] = field(default_factory=list)
    terminal: bool = False
    no_display: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "desktop_id": self.desktop_id,
            "path": str(self.path),
            "name": self.name,
            "exec": self.exec_line,
            "icon": self.icon,
            "comment": self.comment,
            "categories": list(self.categories),
            "terminal": self.terminal,
        }


@dataclass
class ManagedDesktopEntry:
    """Metadata for a bui-generated sandboxed ``.desktop`` entry."""

    entry_id: str  # filename without .desktop, e.g. "bui-work-google-chrome"
    path: Path
    compartment: str
    name: str
    source_path: str
    exec_line: str
    icon_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "path": str(self.path),
            "compartment": self.compartment,
            "name": self.name,
            "source_path": self.source_path,
            "exec": self.exec_line,
            "icon_path": self.icon_path,
        }


def parse_desktop_file(path: Path) -> list[tuple[str, list[tuple[str, str]]]]:
    """Parse a ``.desktop`` file preserving section order and exact key casing.

    Returns:
        List of ``(section_name, [(key, value), ...])`` tuples.
    """
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise DesktopEntryError(f"Failed to read {path}: {e}") from e

    sections: list[tuple[str, list[tuple[str, str]]]] = []
    current_section: str | None = None
    current_items: list[tuple[str, str]] = []

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            if current_section is not None:
                sections.append((current_section, current_items))
            current_section = line[1:-1].strip()
            current_items = []
        elif "=" in line and current_section is not None:
            key, val = line.split("=", 1)
            current_items.append((key.strip(), val.strip()))

    if current_section is not None:
        sections.append((current_section, current_items))

    return sections


def _section_to_dict(items: list[tuple[str, str]]) -> dict[str, str]:
    result: dict[str, str] = {}
    for k, v in items:
        result[k] = v
    return result


def _quote_desktop_exec_arg(arg: str) -> str:
    """Quote an argument according to the Freedesktop Desktop Entry Exec spec."""
    # Field codes like %U must never be quoted
    if arg in _FILE_URL_CODES:
        return arg
    needs_quote = any(c in arg for c in ' \t\n"\'\\><~|&;$*?#()`')
    if not needs_quote and arg:
        return arg
    escaped = (
        arg.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("`", "\\`")
        .replace("$", "\\$")
    )
    return f'"{escaped}"'


def rewrite_desktop_exec(
    original_exec: str,
    compartment: str,
    *,
    extra_binds: list[Path] | None = None,
    detach: bool = True,
    launcher_bin: str = "bui-launch",
) -> str:
    """Rewrite a ``.desktop`` ``Exec=`` line to run via ``bui-launch``.

    Strips metadata field codes (``%i``, ``%c``, ``%k``, etc.) and preserves
    file/URL field codes (``%U``, ``%F``, ``%u``, ``%f``) at the end of the
    rewritten command so desktop launchers still pass opened files/URLs cleanly.
    """
    try:
        tokens = shlex.split(original_exec)
    except ValueError as e:
        raise DesktopEntryError(f"Cannot parse Exec line {original_exec!r}: {e}") from e

    if not tokens:
        raise DesktopEntryError("Empty Exec line in .desktop entry")

    cmd_tokens: list[str] = []
    trailing_codes: list[str] = []
    for tok in tokens:
        if tok in _FILE_URL_CODES:
            trailing_codes.append(tok)
        elif tok in _STRIPPED_CODES:
            continue
        else:
            cmd_tokens.append(tok)

    if not cmd_tokens:
        raise DesktopEntryError(f"No executable found in Exec line: {original_exec!r}")

    wrapped: list[str] = [launcher_bin, compartment]
    if detach:
        wrapped.append("--detach")
    for bind_path in extra_binds or []:
        wrapped.extend(["--bind", str(bind_path)])
    wrapped.append("--")
    wrapped.extend(cmd_tokens)
    wrapped.extend(trailing_codes)

    return " ".join(_quote_desktop_exec_arg(t) for t in wrapped)


def discover_host_desktop_entries(
    *,
    search_dirs: list[Path] | tuple[Path, ...] | None = None,
    include_hidden: bool = False,
    query: str | None = None,
) -> list[DesktopEntryInfo]:
    """Discover installed host ``.desktop`` applications (excluding bui-managed entries)."""
    dirs = search_dirs if search_dirs is not None else DEFAULT_HOST_DESKTOP_DIRS
    seen_ids: set[str] = set()
    entries: list[DesktopEntryInfo] = []
    q = query.lower().strip() if query else ""

    for d in dirs:
        if not d.exists() or not d.is_dir():
            continue
        for path in sorted(d.glob("*.desktop")):
            desktop_id = path.stem
            if desktop_id in seen_ids:
                continue
            try:
                sections = parse_desktop_file(path)
            except DesktopEntryError:
                continue

            main_items = next((items for name, items in sections if name == "Desktop Entry"), None)
            if not main_items:
                continue
            fields = _section_to_dict(main_items)

            # Skip bui-generated entries so we don't list sandboxes as host apps
            if "X-Bui-Compartment" in fields:
                continue
            if fields.get("Type") != "Application":
                continue
            if not fields.get("Name") or not fields.get("Exec"):
                continue

            no_display = (
                fields.get("NoDisplay", "").lower() == "true"
                or fields.get("Hidden", "").lower() == "true"
            )
            if no_display and not include_hidden:
                continue

            cats = [c for c in fields.get("Categories", "").split(";") if c]
            info = DesktopEntryInfo(
                desktop_id=desktop_id,
                path=path,
                name=fields["Name"],
                exec_line=fields["Exec"],
                icon=fields.get("Icon", ""),
                comment=fields.get("Comment", ""),
                categories=cats,
                terminal=fields.get("Terminal", "").lower() == "true",
                no_display=no_display,
            )
            seen_ids.add(desktop_id)

            if q:
                haystack = f"{info.desktop_id} {info.name} {info.comment}".lower()
                if q not in haystack:
                    continue
            entries.append(info)

    entries.sort(key=lambda e: (e.name.lower(), e.desktop_id.lower()))
    return entries


def find_host_desktop_entry(
    spec: str,
    *,
    search_dirs: list[Path] | tuple[Path, ...] | None = None,
) -> DesktopEntryInfo:
    """Resolve a host ``.desktop`` entry by file path, desktop ID, or exact app name."""
    candidate_path = Path(spec).expanduser()
    if candidate_path.is_file():
        sections = parse_desktop_file(candidate_path)
        main_items = next((items for name, items in sections if name == "Desktop Entry"), None)
        if not main_items:
            raise DesktopEntryError(f"Missing [Desktop Entry] section in {candidate_path}")
        fields = _section_to_dict(main_items)
        if not fields.get("Name") or not fields.get("Exec"):
            raise DesktopEntryError(f"Missing Name or Exec in {candidate_path}")
        return DesktopEntryInfo(
            desktop_id=candidate_path.stem,
            path=candidate_path.resolve(),
            name=fields["Name"],
            exec_line=fields["Exec"],
            icon=fields.get("Icon", ""),
            comment=fields.get("Comment", ""),
            categories=[c for c in fields.get("Categories", "").split(";") if c],
            terminal=fields.get("Terminal", "").lower() == "true",
        )

    needle = spec[:-8] if spec.endswith(".desktop") else spec
    entries = discover_host_desktop_entries(search_dirs=search_dirs, include_hidden=True)

    # 1. Exact desktop_id match
    for entry in entries:
        if entry.desktop_id == needle or entry.desktop_id.lower() == needle.lower():
            return entry

    # 2. Exact display Name match (case-insensitive)
    for entry in entries:
        if entry.name.lower() == needle.lower():
            return entry

    raise DesktopEntryError(f"Host .desktop entry not found for {spec!r}")


def _resolve_icon_file(icon_spec: str) -> Path | None:
    """Attempt to resolve a ``.desktop`` ``Icon=`` value to a concrete SVG/PNG file."""
    if not icon_spec:
        return None
    p = Path(icon_spec).expanduser()
    if p.is_file() and p.suffix.lower() in (".svg", ".png"):
        return p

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


def _generate_badged_icon(
    source_icon: str,
    entry_id: str,
    color: str,
    icons_dir: Path,
) -> Path | None:
    """Create a pure-SVG Qubes-colored badged copy of the application icon."""
    icon_file = _resolve_icon_file(source_icon)
    if icon_file is None:
        return None

    try:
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

    icons_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    out_path = icons_dir / f"{entry_id}.svg"
    out_path.write_text(svg, encoding="utf-8")
    return out_path


def _refresh_desktop_database(applications_dir: Path) -> None:
    """Run ``update-desktop-database`` if installed (best-effort)."""
    updater = shutil.which("update-desktop-database")
    if not updater:
        return
    try:
        subprocess.run(
            [updater, str(applications_dir)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _slugify(value: str) -> str:
    return _SLUG_RE.sub("-", value).strip("-") or "app"


def add_desktop_entry(
    compartment_name: str,
    app_spec: str,
    *,
    custom_name: str | None = None,
    extra_binds: list[Path] | None = None,
    badge_icon: bool = True,
    launcher_bin: str = "bui-launch",
    base_dir: Path | None = None,
    applications_dir: Path | None = None,
    icons_dir: Path | None = None,
    search_dirs: list[Path] | tuple[Path, ...] | None = None,
) -> ManagedDesktopEntry:
    """Generate a sandboxed ``.desktop`` entry for ``app_spec`` inside ``compartment_name``."""
    try:
        comp = load_compartment(compartment_name, base_dir=base_dir)
    except CompartmentError as e:
        raise DesktopEntryError(str(e)) from e

    host_entry = find_host_desktop_entry(app_spec, search_dirs=search_dirs)
    sections = parse_desktop_file(host_entry.path)

    apps_dir = applications_dir if applications_dir is not None else BUI_APPLICATIONS_DIR
    ico_dir = icons_dir if icons_dir is not None else BUI_ICONS_DIR

    app_slug = _slugify(host_entry.desktop_id)
    entry_id = f"bui-{comp.name}-{app_slug}"
    out_path = apps_dir / f"{entry_id}.desktop"

    display_name = custom_name or f"{host_entry.name} [{comp.name}]"
    detach = not host_entry.terminal

    badged_icon_path: Path | None = None
    if badge_icon and host_entry.icon:
        badged_icon_path = _generate_badged_icon(host_entry.icon, entry_id, comp.color, ico_dir)

    out_lines: list[str] = []
    rewritten_main_exec = ""

    for sec_name, items in sections:
        out_lines.append(f"[{sec_name}]")
        if sec_name == "Desktop Entry":
            for key, val in items:
                # Drop localized Name[...] so the compartment tag is always shown
                if key == "Name" or key.startswith("Name["):
                    continue
                if key in ("Exec", "TryExec", "DBusActivatable", "Icon", "X-Bui-Compartment", "X-Bui-Source", "X-Bui-Icon"):
                    continue
                out_lines.append(f"{key}={val}")

            rewritten_main_exec = rewrite_desktop_exec(
                host_entry.exec_line,
                comp.name,
                extra_binds=extra_binds,
                detach=detach,
                launcher_bin=launcher_bin,
            )
            out_lines.append(f"Name={display_name}")
            out_lines.append(f"Exec={rewritten_main_exec}")
            if badged_icon_path is not None:
                out_lines.append(f"Icon={badged_icon_path}")
                out_lines.append(f"X-Bui-Icon={badged_icon_path}")
            elif host_entry.icon:
                out_lines.append(f"Icon={host_entry.icon}")
            out_lines.append("DBusActivatable=false")
            out_lines.append(f"X-Bui-Compartment={comp.name}")
            out_lines.append(f"X-Bui-Source={host_entry.path}")
        else:
            # Rewrite Exec= inside [Desktop Action ...] sections too
            for key, val in items:
                if key == "Exec":
                    action_exec = rewrite_desktop_exec(
                        val,
                        comp.name,
                        extra_binds=extra_binds,
                        detach=detach,
                        launcher_bin=launcher_bin,
                    )
                    out_lines.append(f"Exec={action_exec}")
                elif key == "TryExec":
                    continue
                else:
                    out_lines.append(f"{key}={val}")
        out_lines.append("")

    apps_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    out_path.write_text("\n".join(out_lines), encoding="utf-8")

    # Track in compartment metadata
    filename = out_path.name
    if filename not in comp.launchers.desktop_entries:
        comp.launchers.desktop_entries.append(filename)
        save_compartment(comp, base_dir=base_dir)

    _refresh_desktop_database(apps_dir)

    return ManagedDesktopEntry(
        entry_id=entry_id,
        path=out_path,
        compartment=comp.name,
        name=display_name,
        source_path=str(host_entry.path),
        exec_line=rewritten_main_exec,
        icon_path=str(badged_icon_path) if badged_icon_path else "",
    )


def list_managed_desktop_entries(
    *,
    compartment: str | None = None,
    applications_dir: Path | None = None,
) -> list[ManagedDesktopEntry]:
    """List bui-generated ``.desktop`` entries in ``applications_dir``."""
    apps_dir = applications_dir if applications_dir is not None else BUI_APPLICATIONS_DIR
    if not apps_dir.exists():
        return []

    results: list[ManagedDesktopEntry] = []
    for path in sorted(apps_dir.glob("bui-*.desktop")):
        try:
            sections = parse_desktop_file(path)
        except DesktopEntryError:
            continue
        main_items = next((items for name, items in sections if name == "Desktop Entry"), None)
        if not main_items:
            continue
        fields = _section_to_dict(main_items)
        comp_name = fields.get("X-Bui-Compartment")
        if not comp_name:
            continue
        if compartment is not None and comp_name != compartment:
            continue
        results.append(
            ManagedDesktopEntry(
                entry_id=path.stem,
                path=path,
                compartment=comp_name,
                name=fields.get("Name", path.stem),
                source_path=fields.get("X-Bui-Source", ""),
                exec_line=fields.get("Exec", ""),
                icon_path=fields.get("X-Bui-Icon", ""),
            )
        )
    return results


def remove_desktop_entry(
    entry_id: str,
    *,
    base_dir: Path | None = None,
    applications_dir: Path | None = None,
    icons_dir: Path | None = None,
) -> list[str]:
    """Remove a managed ``.desktop`` entry, its cached icon, and compartment tracking."""
    if "/" in entry_id or "\\" in entry_id or entry_id in ("", ".", ".."):
        raise DesktopEntryError(f"Invalid desktop entry ID: {entry_id!r}")

    apps_dir = applications_dir if applications_dir is not None else BUI_APPLICATIONS_DIR
    ico_dir = icons_dir if icons_dir is not None else BUI_ICONS_DIR

    stem = entry_id[:-8] if entry_id.endswith(".desktop") else entry_id
    filename = f"{stem}.desktop"
    desktop_path = apps_dir / filename
    if not desktop_path.exists():
        raise DesktopEntryError(f"Managed desktop entry not found: {desktop_path}")

    comp_name: str | None = None
    icon_to_remove: Path | None = None
    try:
        sections = parse_desktop_file(desktop_path)
        main_items = next((items for name, items in sections if name == "Desktop Entry"), None)
        if main_items:
            fields = _section_to_dict(main_items)
            comp_name = fields.get("X-Bui-Compartment")
            if not comp_name:
                raise DesktopEntryError(
                    f"Refusing to remove non-bui desktop entry: {desktop_path}"
                )
            if fields.get("X-Bui-Icon"):
                icon_to_remove = Path(fields["X-Bui-Icon"])
    except DesktopEntryError:
        raise

    removed: list[str] = []
    desktop_path.unlink()
    removed.append(str(desktop_path))

    # Remove cached badged icon (only if inside icons_dir)
    cached_icon = ico_dir / f"{stem}.svg"
    for ico in {icon_to_remove, cached_icon}:
        if ico is not None and ico.exists():
            try:
                ico.resolve().relative_to(ico_dir.resolve())
                ico.unlink()
                removed.append(str(ico))
            except ValueError:
                pass

    # Untrack from compartment metadata if compartment still exists
    if comp_name:
        try:
            comp = load_compartment(comp_name, base_dir=base_dir)
            if filename in comp.launchers.desktop_entries:
                comp.launchers.desktop_entries.remove(filename)
                save_compartment(comp, base_dir=base_dir)
        except CompartmentError:
            pass

    _refresh_desktop_database(apps_dir)
    return removed
