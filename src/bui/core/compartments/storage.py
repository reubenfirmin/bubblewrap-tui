"""Compartment persistence, lifecycle CRUD, and launcher cleanup."""

from __future__ import annotations

import copy
import json
import os
import shutil
import stat
from pathlib import Path

from bui.core.compartments.model import (
    Compartment,
    CompartmentError,
    CompartmentExistsError,
    CompartmentNotFoundError,
    CompartmentValidationError,
    NetworkOverrides,
    get_compartment_dir,
    resolve_base_dir,
    validate_compartment_name,
)
from bui.core.fileutils import atomic_write_json, safe_rmtree
from bui.core.model.bound_directory import BoundDirectory

_SHIM_MARKER_PREFIX = "# bui-managed-shim:"


def _is_managed_shim_file(path: Path) -> bool:
    """Return True if ``path`` is a text script carrying the bui shim marker."""
    if not path.exists() or path.is_dir():
        return False
    try:
        with path.open("rb") as f:
            head = f.read(512)
        return _SHIM_MARKER_PREFIX in head.decode("utf-8", errors="ignore")
    except OSError:
        return False


def create_compartment(
    name: str,
    *,
    policy: str = "untrusted",
    color: str = "blue",
    disposable: bool = False,
    bound_dirs: list[BoundDirectory] | None = None,
    env_vars: dict[str, str] | None = None,
    network: NetworkOverrides | None = None,
    dbus_talk: list[str] | None = None,
    dbus_own: list[str] | None = None,
    dbus_see: list[str] | None = None,
    description: str = "",
    base_dir: Path | None = None,
) -> Compartment:
    """Create and persist a new compartment."""
    compartment = Compartment(
        name=name,
        policy=policy,
        color=color,
        disposable=disposable,
        bound_dirs=list(bound_dirs) if bound_dirs else [],
        env_vars=dict(env_vars) if env_vars else {},
        network=copy.deepcopy(network) if network else NetworkOverrides(),
        dbus_talk=list(dbus_talk) if dbus_talk else [],
        dbus_own=list(dbus_own) if dbus_own else [],
        dbus_see=list(dbus_see) if dbus_see else [],
        description=description,
    )

    comp_dir = compartment.get_dir(base_dir)
    meta_path = compartment.get_metadata_path(base_dir)
    if meta_path.exists() or comp_dir.exists():
        raise CompartmentExistsError(f"Compartment '{name}' already exists")

    comp_dir.mkdir(parents=True, mode=0o700)
    if not compartment.disposable:
        compartment.get_home_dir(base_dir).mkdir(mode=0o700)

    atomic_write_json(meta_path, compartment.to_dict())
    return compartment


def load_compartment(name: str, base_dir: Path | None = None) -> Compartment:
    """Load an existing compartment from disk."""
    validate_compartment_name(name)
    meta_path = get_compartment_dir(name, base_dir) / "compartment.json"
    if not meta_path.exists():
        raise CompartmentNotFoundError(f"Compartment '{name}' not found")

    try:
        data = json.loads(meta_path.read_text())
    except json.JSONDecodeError as e:
        raise CompartmentError(f"Corrupted compartment metadata {meta_path}: {e}") from e
    except OSError as e:
        raise CompartmentError(f"Failed to read compartment {meta_path}: {e}") from e

    compartment = Compartment.from_dict(data)
    if compartment.name != name:
        raise CompartmentValidationError(
            f"Compartment metadata name {compartment.name!r} does not match directory {name!r}"
        )
    return compartment


def save_compartment(compartment: Compartment, base_dir: Path | None = None) -> None:
    """Persist changes to an existing compartment."""
    meta_path = compartment.get_metadata_path(base_dir)
    if not compartment.get_dir(base_dir).exists():
        raise CompartmentNotFoundError(f"Compartment '{compartment.name}' not found")
    if not compartment.disposable:
        compartment.get_home_dir(base_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
    atomic_write_json(meta_path, compartment.to_dict())


def list_compartments(base_dir: Path | None = None) -> list[Compartment]:
    """Return all valid compartments sorted by name."""
    root = resolve_base_dir(base_dir)
    if not root.exists():
        return []

    compartments: list[Compartment] = []
    for entry in sorted(root.iterdir()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        meta_path = entry / "compartment.json"
        if not meta_path.exists():
            continue
        try:
            compartments.append(load_compartment(entry.name, base_dir=base_dir))
        except CompartmentError:
            continue
    return compartments


def _ignore_special_files(directory: str, names: list[str]) -> set[str]:
    """Skip FIFOs, sockets, and device nodes so cloning a compartment home never hangs."""
    ignored: set[str] = set()
    for name in names:
        try:
            mode = os.lstat(os.path.join(directory, name)).st_mode
        except OSError:
            ignored.add(name)
            continue
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode)):
            ignored.add(name)
    return ignored


def _stop_running_compartment_instances(
    name: str,
    *,
    running_dir: Path | None = None,
) -> None:
    """Stop any live running instances of ``name`` before destructive reset/destroy."""
    try:
        from bui.core.runtime.inspector import kill_instance
        from bui.core.runtime.registry import get_running_instances_for

        matches = get_running_instances_for(name, running_dir=running_dir)
    except Exception:
        return
    for inst in matches:
        try:
            kill_instance(inst, running_dir=running_dir)
        except Exception:
            pass


def clone_compartment(
    src_name: str,
    dst_name: str,
    *,
    copy_home: bool = True,
    base_dir: Path | None = None,
) -> Compartment:
    """Clone an existing compartment (policy, overrides, and optionally home data).

    Tracked launchers (``.desktop`` entries and CLI shims) are intentionally NOT
    copied so the clone does not collide with the source's host launcher files.
    Special files (FIFOs, sockets, device nodes) are skipped so cloning never hangs.
    """
    src = load_compartment(src_name, base_dir=base_dir)
    validate_compartment_name(dst_name)

    dst = create_compartment(
        dst_name,
        policy=src.policy,
        color=src.color,
        disposable=src.disposable,
        bound_dirs=copy.deepcopy(src.bound_dirs),
        env_vars=dict(src.env_vars),
        network=copy.deepcopy(src.network),
        dbus_talk=list(src.dbus_talk),
        dbus_own=list(src.dbus_own),
        dbus_see=list(src.dbus_see),
        description=src.description,
        base_dir=base_dir,
    )

    if copy_home and not src.disposable:
        src_home = src.get_home_dir(base_dir)
        dst_home = dst.get_home_dir(base_dir)
        if src_home.exists():
            shutil.copytree(
                src_home,
                dst_home,
                symlinks=True,
                dirs_exist_ok=True,
                ignore=_ignore_special_files,
            )

    return dst


def reset_compartment(
    name: str,
    base_dir: Path | None = None,
    *,
    running_dir: Path | None = None,
) -> None:
    """Wipe a compartment's persistent home directory while keeping its config.

    Stops any live running instances first to avoid deleting files under active sandboxes.
    """
    compartment = load_compartment(name, base_dir=base_dir)
    _stop_running_compartment_instances(compartment.name, running_dir=running_dir)
    home_dir = compartment.get_home_dir(base_dir)
    if home_dir.exists() or home_dir.is_symlink():
        safe_rmtree(home_dir)
    if not compartment.disposable:
        home_dir.mkdir(parents=True, exist_ok=True, mode=0o700)


def destroy_compartment(
    name: str,
    *,
    base_dir: Path | None = None,
    bin_dir: Path | None = None,
    applications_dir: Path | None = None,
    icons_dir: Path | None = None,
    running_dir: Path | None = None,
) -> dict[str, list[str]]:
    """Destroy a compartment, stopping running instances and removing launchers and state."""
    compartment = load_compartment(name, base_dir=base_dir)
    _stop_running_compartment_instances(compartment.name, running_dir=running_dir)
    bin_root = bin_dir if bin_dir is not None else (Path.home() / ".local" / "bin")
    apps_root = (
        applications_dir
        if applications_dir is not None
        else (Path.home() / ".local" / "share" / "applications")
    )
    icons_root = (
        icons_dir
        if icons_dir is not None
        else (Path.home() / ".local" / "share" / "icons" / "bui")
    )

    removed_shims: list[str] = []
    for shim_name in compartment.launchers.shims:
        if "/" in shim_name or "\\" in shim_name or shim_name in ("", ".", ".."):
            continue
        shim_path = bin_root / shim_name
        if shim_path.exists() and _is_managed_shim_file(shim_path):
            shim_path.unlink()
            removed_shims.append(str(shim_path))

    removed_desktop: list[str] = []
    removed_icons: list[str] = []
    for desktop_id in compartment.launchers.desktop_entries:
        if "/" in desktop_id or "\\" in desktop_id or desktop_id in ("", ".", ".."):
            continue
        filename = desktop_id if desktop_id.endswith(".desktop") else f"{desktop_id}.desktop"
        stem = filename[:-8]
        desktop_path = apps_root / filename
        if desktop_path.exists() or desktop_path.is_symlink():
            desktop_path.unlink()
            removed_desktop.append(str(desktop_path))
        icon_path = icons_root / f"{stem}.svg"
        if icon_path.exists() or icon_path.is_symlink():
            icon_path.unlink()
            removed_icons.append(str(icon_path))

    comp_dir = compartment.get_dir(base_dir)
    safe_rmtree(comp_dir)

    return {
        "removed_shims": removed_shims,
        "removed_desktop_entries": removed_desktop,
        "removed_icons": removed_icons,
        "removed_dir": [str(comp_dir)],
    }
