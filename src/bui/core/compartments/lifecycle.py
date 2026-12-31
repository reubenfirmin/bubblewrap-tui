"""Multi-subsystem compartment teardown orchestration (#282).

Lives above both ``compartments/storage.py`` and ``compartments/secrets/`` so
low-level compartment persistence never depends on secrets, desktop entries, or
PipeWire media state (breaking the ``storage <-> secrets`` cycle).
"""

from __future__ import annotations

from pathlib import Path

from bui.core.compartments import secrets as compartment_secrets
from bui.core.compartments.model import Compartment, CompartmentError, NetworkOverrides
from bui.core.compartments.secrets.journal import SecretsRecoveryState
from bui.core.compartments.storage import (
    _load_compartment_unlocked,
    _stop_running_compartment_instances,
    compartment_lock,
    compartments_inventory_lock,
    create_compartment as _storage_create_compartment,
)
from bui.core.model.bound_directory import BoundDirectory
from bui.core.paths import get_applications_dir, get_bin_dir, get_icons_dir
from bui.core.primitives.fs_tree import safe_rmtree


def create_compartment(
    name: str,
    *,
    policy: str = "untrusted",
    color: str = "blue",
    disposable: bool = False,
    compact_header: bool = False,
    bound_dirs: list[BoundDirectory] | None = None,
    env_vars: dict[str, str] | None = None,
    network: NetworkOverrides | None = None,
    dbus_talk: list[str] | None = None,
    dbus_own: list[str] | None = None,
    dbus_see: list[str] | None = None,
    description: str = "",
    secrets_backend: str | None = None,
    base_dir: Path | None = None,
) -> Compartment:
    """Create and persist a new compartment, defaulting to keyring when Secret Service is ready (#345).

    Lives in ``lifecycle.py`` above both ``storage.py`` and ``secrets/`` so
    low-level storage persistence remains completely independent of secrets.
    """
    resolved_backend = (
        compartment_secrets.default_secrets_backend()
        if secrets_backend is None
        else secrets_backend
    )
    return _storage_create_compartment(
        name,
        policy=policy,
        color=color,
        disposable=disposable,
        compact_header=compact_header,
        bound_dirs=bound_dirs,
        env_vars=env_vars,
        network=network,
        dbus_talk=dbus_talk,
        dbus_own=dbus_own,
        dbus_see=dbus_see,
        description=description,
        secrets_backend=resolved_backend,
        base_dir=base_dir,
    )


def destroy_compartment(
    name: str,
    *,
    base_dir: Path | None = None,
    bin_dir: Path | None = None,
    applications_dir: Path | None = None,
    icons_dir: Path | None = None,
    running_dir: Path | None = None,
) -> dict[str, list[str]]:
    """Destroy a compartment, stopping running instances and removing launchers, secrets, and state."""
    from bui.core.desktop.entries import DesktopEntryError, _verify_existing_desktop_ownership
    from bui.core.desktop.pipewire_media import PipeWireMediaError, clear_compartment_media_permissions
    from bui.core.desktop.shims import _parse_shim_metadata

    with compartments_inventory_lock(base_dir=base_dir, shared=True):
        with compartment_lock(name, base_dir=base_dir, shared=False):
            compartment, _ = _load_compartment_unlocked(name, base_dir=base_dir)
            _stop_running_compartment_instances(compartment.name, running_dir=running_dir)

            # Preflight keyring readiness BEFORE deleting shims, .desktop launchers, or state
            # so a locked/unavailable keyring fails closed without partially dismantling launchers (#315 / L-01).
            needs_kr_purge = SecretsRecoveryState.needs_destroy_purge(compartment)
            if needs_kr_purge:
                kr = compartment_secrets.detect_keyring_status()
                if not kr.ready:
                    raise CompartmentError(
                        f"Cannot purge keyring secrets for compartment '{name}': {kr.reason}. "
                        "Restore/unlock the keyring before destroying this compartment."
                    )

            bin_root = bin_dir if bin_dir is not None else get_bin_dir()
            apps_root = applications_dir if applications_dir is not None else get_applications_dir()
            icons_root = icons_dir if icons_dir is not None else get_icons_dir()

            removed_shims: list[str] = []
            for shim_name in compartment.launchers.shims:
                if "/" in shim_name or "\\" in shim_name or shim_name in ("", ".", ".."):
                    continue
                shim_path = bin_root / shim_name
                if not shim_path.exists() or shim_path.is_symlink():
                    continue
                parsed_shim = _parse_shim_metadata(shim_path)
                if parsed_shim is not None and parsed_shim.compartment == compartment.name:
                    shim_path.unlink()
                    removed_shims.append(str(shim_path))

            removed_desktop: list[str] = []
            removed_icons: list[str] = []
            skipped_desktop: list[str] = []
            for desktop_id in compartment.launchers.desktop_entries:
                if "/" in desktop_id or "\\" in desktop_id or desktop_id in ("", ".", ".."):
                    continue
                filename = desktop_id if desktop_id.endswith(".desktop") else f"{desktop_id}.desktop"
                stem = filename[:-8]
                desktop_path = apps_root / filename
                if not desktop_path.exists() and not desktop_path.is_symlink():
                    continue
                icon_path = icons_root / f"{stem}.svg"
                try:
                    _verify_existing_desktop_ownership(
                        desktop_path,
                        action="remove",
                        expected_compartment=compartment.name,
                        entry_id=stem,
                        expected_icon_path=icon_path,
                    )
                except (DesktopEntryError, OSError) as e:
                    skipped_desktop.append(f"{desktop_path}: {e}")
                    continue
                desktop_path.unlink()
                removed_desktop.append(str(desktop_path))
                if icon_path.is_file() and not icon_path.is_symlink():
                    icon_path.unlink()
                    removed_icons.append(str(icon_path))

            # Purge keyring secrets BEFORE deleting comp_dir (so media_id & pending purge
            # state are preserved if purging fails during an outage, #236).
            if needs_kr_purge:
                keys_to_purge = SecretsRecoveryState.all_keys_to_purge(compartment)
                compartment_secrets.purge_compartment_keyring_secrets(
                    compartment.media_id, keys_to_purge
                )

            comp_dir = compartment.get_dir(base_dir)
            safe_rmtree(comp_dir)

    try:
        clear_compartment_media_permissions(compartment.media_id)
    except (PipeWireMediaError, OSError):
        pass

    return {
        "removed_shims": removed_shims,
        "removed_desktop_entries": removed_desktop,
        "removed_icons": removed_icons,
        "skipped_desktop_entries": skipped_desktop,
        "removed_dir": [str(comp_dir)],
    }
