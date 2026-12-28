"""Freedesktop ``.desktop`` entry discovery and managed launcher CRUD."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bui.core.compartments import CompartmentError, load_compartment, save_compartment
from bui.core.desktop.icons import (
    BUI_ICONS_DIR,
    COLOR_HEX,
    MAX_ICON_BYTES,
    generate_badged_icon as _generate_badged_icon,
)
from bui.core.desktop.parser import (
    DesktopEntryError,
    DesktopEntryInfo,
    parse_desktop_file,
    rewrite_desktop_exec,
    section_to_dict as _section_to_dict,
    slugify_desktop_id as _slugify,
)
from bui.core.paths import get_applications_dir, get_state_dir, get_xdg_data_home

# Default user location per XDG Base Directory Specification
BUI_APPLICATIONS_DIR = get_applications_dir()

# Standard directories searched for host .desktop applications
DEFAULT_HOST_DESKTOP_DIRS: tuple[Path, ...] = (
    BUI_APPLICATIONS_DIR,
    get_xdg_data_home() / "flatpak" / "exports" / "share" / "applications",
    Path("/var/lib/flatpak/exports/share/applications"),
    Path("/usr/local/share/applications"),
    Path("/usr/share/applications"),
)

__all__ = [
    "BUI_APPLICATIONS_DIR",
    "BUI_ICONS_DIR",
    "COLOR_HEX",
    "DEFAULT_HOST_DESKTOP_DIRS",
    "DesktopEntryError",
    "DesktopEntryInfo",
    "MAX_ICON_BYTES",
    "ManagedDesktopEntry",
    "add_desktop_entry",
    "discover_host_desktop_entries",
    "ensure_manager_desktop_entry",
    "find_host_desktop_entry",
    "install_manager_desktop_entry",
    "list_managed_desktop_entries",
    "parse_desktop_file",
    "remove_desktop_entry",
    "rewrite_desktop_exec",
]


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

    for entry in entries:
        if entry.desktop_id == needle or entry.desktop_id.lower() == needle.lower():
            return entry

    for entry in entries:
        if entry.name.lower() == needle.lower():
            return entry

    raise DesktopEntryError(f"Host .desktop entry not found for {spec!r}")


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
    if any(ch in display_name for ch in ("\n", "\r", "\x00")):
        raise DesktopEntryError(
            f"Invalid desktop entry name {display_name!r}: control/newline characters not allowed"
        )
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
                if key == "Name" or key.startswith("Name["):
                    continue
                if key in (
                    "Exec",
                    "TryExec",
                    "Path",
                    "DBusActivatable",
                    "Icon",
                    "X-Bui-Compartment",
                    "X-Bui-Source",
                    "X-Bui-Icon",
                ):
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

    import os
    import uuid
    from bui.core.fileutils import write_file_atomic

    apps_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    # Refuse overwriting a desktop entry owned by a different compartment (#205)
    if out_path.is_file() and not out_path.is_symlink():
        try:
            existing_sections = parse_desktop_file(out_path)
            existing_main = next((items for sname, items in existing_sections if sname == "Desktop Entry"), None)
            existing_owner = _section_to_dict(existing_main).get("X-Bui-Compartment") if existing_main else None
            if existing_owner and existing_owner != comp.name:
                raise DesktopEntryError(
                    f"Desktop entry '{entry_id}' is already owned by compartment '{existing_owner}'."
                )
        except DesktopEntryError:
            raise
        except OSError:
            pass

    tmp_desktop = apps_dir / f".{entry_id}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        write_file_atomic(tmp_desktop, "\n".join(out_lines), 0o644)
        os.replace(tmp_desktop, out_path)
    except Exception:
        tmp_desktop.unlink(missing_ok=True)
        raise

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

    removed: list[str] = []
    desktop_path.unlink()
    removed.append(str(desktop_path))

    cached_icon = ico_dir / f"{stem}.svg"
    for ico in {icon_to_remove, cached_icon}:
        if ico is not None and ico.exists():
            try:
                ico.resolve().relative_to(ico_dir.resolve())
                ico.unlink()
                removed.append(str(ico))
            except ValueError:
                pass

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


def install_manager_desktop_entry(
    *,
    applications_dir: Path | None = None,
    exec_cmd: str = "bui",
) -> Path:
    """Create a ``.desktop`` launcher so the Compartment Manager TUI opens from desktop menus."""
    import os
    import uuid
    from bui.core.fileutils import write_file_atomic

    apps_dir = applications_dir if applications_dir is not None else get_applications_dir()
    apps_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    desktop_path = apps_dir / "bui.desktop"
    content = (
        "[Desktop Entry]\n"
        "Version=1.0\n"
        "Type=Application\n"
        "Name=bui Compartment Manager\n"
        "Comment=Qubes-style compartment manager built on Bubblewrap\n"
        f"Exec={exec_cmd}\n"
        "Terminal=true\n"
        "Categories=System;Security;Utility;\n"
        "Keywords=sandbox;bubblewrap;qubes;bui;compartments;\n"
    )
    tmp_desktop = apps_dir / f".bui.desktop.{uuid.uuid4().hex[:8]}.tmp"
    try:
        write_file_atomic(tmp_desktop, content, 0o644)
        os.replace(tmp_desktop, desktop_path)
    except Exception:
        tmp_desktop.unlink(missing_ok=True)
        raise
    return desktop_path


def ensure_manager_desktop_entry(
    *,
    home_dir: Path | None = None,
    applications_dir: Path | None = None,
    state_dir: Path | None = None,
    exec_cmd: str = "bui",
) -> Path | None:
    """Silently install ``bui.desktop`` once on first launch if ``~/Desktop`` exists.

    Records a sentinel file (``.desktop-installed``) in bui's state directory so
    subsequent launches do a single ``stat()`` and deleted shortcuts are never
    recreated. Fails silently on read-only or headless environments.
    """
    state_root = state_dir if state_dir is not None else get_state_dir()
    sentinel = state_root / ".desktop-installed"
    if sentinel.exists():
        return None

    home = home_dir if home_dir is not None else Path.home()
    if not (home / "Desktop").is_dir():
        return None

    try:
        desktop_path = install_manager_desktop_entry(
            applications_dir=applications_dir,
            exec_cmd=exec_cmd,
        )
        state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        sentinel.write_text(f"{desktop_path}\n", encoding="utf-8")
        return desktop_path
    except OSError:
        return None
