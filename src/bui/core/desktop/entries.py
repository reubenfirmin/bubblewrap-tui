"""Freedesktop ``.desktop`` entry discovery and managed launcher CRUD."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bui.core.compartments import (
    CompartmentError,
    load_compartment,
    update_compartment,
    validate_secret_key,
)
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
    validate_desktop_value,
)
from bui.core.desktop.shims import ShimError, resolve_launcher_bin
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


def _verify_existing_desktop_ownership(
    desktop_path: Path,
    *,
    action: str = "modify",
    expected_compartment: str | None = None,
    entry_id: str | None = None,
    expected_icon_path: Path | None = None,
) -> tuple[str, Path | None]:
    """Verify positive, unambiguous compartment ownership of an existing ``.desktop`` file.

    Refuses symlinks, non-regular files, unreadable/malformed files, missing or
    empty ``[Desktop Entry]`` sections, duplicate/conflicting ``X-Bui-Compartment``
    or ``X-Bui-Icon`` keys, missing ``X-Bui-Compartment``, compartment owner
    mismatches, and tampered ``X-Bui-Icon`` paths (#224).
    """
    if desktop_path.is_symlink():
        raise DesktopEntryError(
            f"Refusing to {action} symlinked desktop entry: {desktop_path}"
        )
    if not desktop_path.is_file():
        raise DesktopEntryError(
            f"Refusing to {action} non-regular desktop entry: {desktop_path}"
        )

    sections = parse_desktop_file(desktop_path)
    seen_groups: set[str] = set()
    for group_name, _group_items in sections:
        if group_name in seen_groups:
            raise DesktopEntryError(
                f"Refusing to {action} ambiguous desktop entry with duplicate [{group_name}] section: {desktop_path}"
            )
        seen_groups.add(group_name)
    main_sections = [items for name, items in sections if name == "Desktop Entry"]
    if not main_sections or not main_sections[0]:
        raise DesktopEntryError(
            f"Refusing to {action} malformed desktop entry without [Desktop Entry]: {desktop_path}"
        )
    main_items = main_sections[0]

    owners = [val.strip() for key, val in main_items if key == "X-Bui-Compartment"]
    if not owners or not owners[0]:
        raise DesktopEntryError(
            f"Refusing to {action} non-bui desktop entry without X-Bui-Compartment: {desktop_path}"
        )
    if len(owners) > 1 or any(not o for o in owners):
        raise DesktopEntryError(
            f"Refusing to {action} ambiguous desktop entry with multiple X-Bui-Compartment keys: {desktop_path}"
        )
    owner = owners[0]

    icons = [val.strip() for key, val in main_items if key == "X-Bui-Icon"]
    if len(icons) > 1:
        raise DesktopEntryError(
            f"Refusing to {action} ambiguous desktop entry with multiple X-Bui-Icon keys: {desktop_path}"
        )

    if expected_compartment is not None and owner != expected_compartment:
        label = entry_id or desktop_path.stem
        raise DesktopEntryError(
            f"Desktop entry '{label}' is owned by compartment '{owner}', not '{expected_compartment}'."
        )

    icon_path: Path | None = None
    if icons and icons[0]:
        icon_path = Path(icons[0])
        if expected_icon_path is not None:
            if icon_path.is_symlink() or icon_path.resolve() != expected_icon_path.resolve():
                raise DesktopEntryError(
                    f"Refusing to {action} desktop entry with unexpected X-Bui-Icon target "
                    f"{icons[0]!r} (expected {expected_icon_path})"
                )

    return owner, icon_path


def add_desktop_entry(
    compartment_name: str,
    app_spec: str,
    *,
    custom_name: str | None = None,
    extra_binds: list[Path] | None = None,
    no_secrets: bool = False,
    secret_names: list[str] | None = None,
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

    import os

    from bui.core.fileutils import write_text_atomic_replace

    display_name = custom_name or f"{host_entry.name} [{comp.name}]"
    validate_desktop_value(display_name, "desktop entry name")
    validate_desktop_value(str(host_entry.path), "desktop source path")
    if host_entry.icon:
        validate_desktop_value(host_entry.icon, "desktop icon")
    for bind_path in extra_binds or []:
        validate_desktop_value(str(bind_path), "extra bind path")
    if no_secrets and secret_names:
        raise DesktopEntryError("Cannot combine --no-secrets with --secret")
    validated_secrets: list[str] = []
    for sec_key in secret_names or []:
        try:
            validated_secrets.append(validate_secret_key(sec_key))
        except CompartmentError as e:
            raise DesktopEntryError(str(e)) from e
    try:
        resolved_launcher = resolve_launcher_bin(launcher_bin)
    except ShimError as e:
        raise DesktopEntryError(str(e)) from e
    validate_desktop_value(resolved_launcher, "launcher binary")

    # Verify positive ownership of any existing destination BEFORE generating
    # icons or touching any files on disk (#205, #224).
    if os.path.lexists(out_path):
        _verify_existing_desktop_ownership(
            out_path,
            expected_compartment=comp.name,
            entry_id=entry_id,
        )

    detach = not host_entry.terminal

    badged_icon_path: Path | None = None
    if badge_icon and host_entry.icon:
        badged_icon_path = _generate_badged_icon(host_entry.icon, entry_id, comp.color, ico_dir)
        if badged_icon_path is not None:
            validate_desktop_value(str(badged_icon_path), "badged icon path")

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
                no_secrets=no_secrets,
                secret_names=validated_secrets or None,
                detach=detach,
                launcher_bin=resolved_launcher,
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
                        no_secrets=no_secrets,
                        secret_names=validated_secrets or None,
                        detach=detach,
                        launcher_bin=resolved_launcher,
                    )
                    out_lines.append(f"Exec={action_exec}")
                elif key == "TryExec":
                    continue
                else:
                    out_lines.append(f"{key}={val}")
        out_lines.append("")

    apps_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    write_text_atomic_replace(out_path, "\n".join(out_lines), 0o644, private_dir=False)

    filename = out_path.name

    def _add_entry_meta(c) -> None:
        if filename not in c.launchers.desktop_entries:
            c.launchers.desktop_entries.append(filename)

    try:
        update_compartment(
            comp.name,
            _add_entry_meta,
            base_dir=base_dir,
            expected_media_id=comp.media_id,
        )
    except CompartmentError as e:
        raise DesktopEntryError(str(e)) from e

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
    expected_compartment: str | None = None,
    base_dir: Path | None = None,
    applications_dir: Path | None = None,
    icons_dir: Path | None = None,
) -> list[str]:
    """Remove a managed ``.desktop`` entry, its cached icon, and compartment tracking."""
    import os

    if "/" in entry_id or "\\" in entry_id or entry_id in ("", ".", ".."):
        raise DesktopEntryError(f"Invalid desktop entry ID: {entry_id!r}")

    apps_dir = applications_dir if applications_dir is not None else BUI_APPLICATIONS_DIR
    ico_dir = icons_dir if icons_dir is not None else BUI_ICONS_DIR

    stem = entry_id[:-8] if entry_id.endswith(".desktop") else entry_id
    filename = f"{stem}.desktop"
    desktop_path = apps_dir / filename
    if not os.path.lexists(desktop_path):
        raise DesktopEntryError(f"Managed desktop entry not found: {desktop_path}")

    cached_icon = ico_dir / f"{stem}.svg"
    comp_name, _icon_path = _verify_existing_desktop_ownership(
        desktop_path,
        action="remove",
        expected_compartment=expected_compartment,
        entry_id=stem,
        expected_icon_path=cached_icon,
    )

    removed: list[str] = []
    desktop_path.unlink()
    removed.append(str(desktop_path))

    if cached_icon.exists() and not cached_icon.is_symlink():
        try:
            resolved_icon = cached_icon.resolve()
            resolved_icon.relative_to(ico_dir.resolve())
            if resolved_icon == cached_icon.resolve():
                cached_icon.unlink()
                removed.append(str(cached_icon))
        except ValueError:
            pass

    if comp_name:
        try:
            def _remove_entry_meta(c) -> None:
                if filename in c.launchers.desktop_entries:
                    c.launchers.desktop_entries.remove(filename)

            update_compartment(comp_name, _remove_entry_meta, base_dir=base_dir)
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
    import stat
    import uuid
    from bui.core.fileutils import write_file_atomic

    if not isinstance(exec_cmd, str) or not exec_cmd.strip():
        raise ValueError("Manager desktop entry exec_cmd must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in exec_cmd):
        raise ValueError(f"Manager desktop entry exec_cmd contains control characters: {exec_cmd!r}")

    my_uid = os.getuid()
    apps_dir = applications_dir if applications_dir is not None else get_applications_dir()
    if os.path.lexists(apps_dir):
        dir_st = os.lstat(apps_dir)
        if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
            raise OSError(f"Refusing to install desktop entry into non-directory or symlink: {apps_dir}")
        if dir_st.st_uid != my_uid:
            raise PermissionError(
                f"Refusing to install desktop entry into directory not owned by uid {my_uid}: {apps_dir}"
            )
    else:
        apps_dir.mkdir(parents=True, exist_ok=True, mode=0o755)

    desktop_path = apps_dir / "bui.desktop"
    if os.path.lexists(desktop_path):
        dest_st = os.lstat(desktop_path)
        if stat.S_ISLNK(dest_st.st_mode) or not stat.S_ISREG(dest_st.st_mode):
            raise OSError(
                f"Refusing to overwrite symlink or non-regular desktop entry: {desktop_path}"
            )
        if dest_st.st_uid != my_uid:
            raise PermissionError(
                f"Refusing to overwrite desktop entry not owned by uid {my_uid}: {desktop_path}"
            )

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
    """Install ``bui.desktop`` once during interactive first-run setup if ``~/Desktop`` exists.

    Records a private ``0o600`` sentinel file (``.desktop-installed``) in bui's
    state directory atomically without following symlinks so deleted shortcuts
    are never recreated (#314 / M-10). Fails silently on read-only or headless
    environments.
    """
    import os
    from bui.core.fileutils import ensure_private_dir, write_text_atomic_replace

    state_root = state_dir if state_dir is not None else get_state_dir()
    sentinel = state_root / ".desktop-installed"
    if os.path.lexists(sentinel):
        return None

    home = home_dir if home_dir is not None else Path.home()
    if not (home / "Desktop").is_dir():
        return None

    try:
        desktop_path = install_manager_desktop_entry(
            applications_dir=applications_dir,
            exec_cmd=exec_cmd,
        )
        ensure_private_dir(state_root)
        write_text_atomic_replace(sentinel, f"{desktop_path}\n", 0o600)
        return desktop_path
    except (OSError, ValueError):
        return None
