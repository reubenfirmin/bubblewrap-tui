"""Qubes-style compartment model, storage, and lifecycle management.

A Compartment represents a named, isolated environment with:
- A base policy (profile name or path)
- Per-compartment overrides (extra bound directories, env vars, network rules)
- Either a persistent plain-bind ``$HOME`` directory (safe for concurrent
  launches, no overlayfs workdir conflicts) or a disposable ``tmpfs`` home
- Tracked launchers (``.desktop`` entries and CLI shims) cleaned up on destroy
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bui.core.fileutils import write_file_atomic
from bui.core.model.bound_directory import BoundDirectory
from bui.core.model.overlay_config import OverlayConfig
from bui.core.model.sandbox_config import SandboxConfig

# Base storage directory for compartments
BUI_COMPARTMENTS_DIR = Path.home() / ".local" / "state" / "bui" / "compartments"

# Qubes-inspired color palette for visual identification
COMPARTMENT_COLORS: tuple[str, ...] = (
    "blue",
    "green",
    "yellow",
    "orange",
    "red",
    "purple",
    "gray",
    "black",
)

# Valid compartment name: 1-64 chars, starts with alphanumeric, no slashes/spaces
_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

_VALID_NETWORK_MODES = {"off", "filter", "audit"}
_VALID_FILTER_MODES = {"off", "whitelist", "blacklist"}


class CompartmentError(Exception):
    """Base error for compartment operations."""


class CompartmentValidationError(CompartmentError):
    """Raised when compartment name, color, or metadata is invalid."""


class CompartmentExistsError(CompartmentError):
    """Raised when attempting to create a compartment that already exists."""


class CompartmentNotFoundError(CompartmentError):
    """Raised when a requested compartment does not exist."""


def validate_compartment_name(name: str) -> str:
    """Validate and return a safe compartment name.

    Rejects empty names, path traversal, leading dots/hyphens, whitespace,
    and shell metacharacters.
    """
    if not isinstance(name, str) or not _NAME_RE.match(name):
        raise CompartmentValidationError(
            f"Invalid compartment name {name!r}: must be 1-64 characters, "
            "start with a letter or digit, and contain only letters, digits, '.', '_', or '-'."
        )
    if ".." in name:
        raise CompartmentValidationError(
            f"Invalid compartment name {name!r}: '..' is not allowed."
        )
    return name


def validate_compartment_color(color: str) -> str:
    """Validate compartment color tag."""
    if not isinstance(color, str) or color not in COMPARTMENT_COLORS:
        allowed = ", ".join(COMPARTMENT_COLORS)
        raise CompartmentValidationError(
            f"Invalid color {color!r}: must be one of {allowed}."
        )
    return color


def _resolve_base_dir(base_dir: Path | None = None) -> Path:
    """Return the compartments root directory."""
    if base_dir is not None:
        return base_dir
    return BUI_COMPARTMENTS_DIR


def _now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    """Atomically write JSON with 0o600 permissions via temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = path.parent / f".{path.name}.{uuid.uuid4().hex[:8]}.tmp"
    content = json.dumps(data, indent=2) + "\n"
    try:
        write_file_atomic(tmp_path, content, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _safe_rmtree(path: Path) -> None:
    """Remove a directory tree without following symlinks outside it.

    Ensures owner rwx permissions on real directories (not symlinks) before
    deletion so read-only files/directories created inside a sandbox home can
    always be cleaned up.
    """
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink():
        path.unlink()
        return

    for root, dirs, files in os.walk(path, topdown=True, followlinks=False):
        root_path = Path(root)
        try:
            st = root_path.lstat()
            if st.st_mode & 0o700 != 0o700:
                os.chmod(root_path, (st.st_mode & 0o7777) | 0o700)
        except OSError:
            pass
        # Do not descend into symlinked directories
        real_dirs = []
        for d in dirs:
            dp = root_path / d
            if not dp.is_symlink():
                real_dirs.append(d)
        dirs[:] = real_dirs

    shutil.rmtree(path)


@dataclass
class NetworkOverrides:
    """Per-compartment overrides applied on top of the base policy's network config."""

    share_net: bool | None = None
    network_mode: str | None = None  # "off", "filter", "audit"
    hostname_mode: str | None = None  # "off", "whitelist", "blacklist"
    extra_hosts: list[str] = field(default_factory=list)
    ip_mode: str | None = None  # "off", "whitelist", "blacklist"
    extra_cidrs: list[str] = field(default_factory=list)
    expose_ports: list[int] = field(default_factory=list)
    host_ports: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "share_net": self.share_net,
            "network_mode": self.network_mode,
            "hostname_mode": self.hostname_mode,
            "extra_hosts": list(self.extra_hosts),
            "ip_mode": self.ip_mode,
            "extra_cidrs": list(self.extra_cidrs),
            "expose_ports": list(self.expose_ports),
            "host_ports": list(self.host_ports),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> NetworkOverrides:
        if not data:
            return cls()
        if not isinstance(data, dict):
            raise CompartmentValidationError("network overrides must be a JSON object")

        network_mode = data.get("network_mode")
        if network_mode is not None and network_mode not in _VALID_NETWORK_MODES:
            raise CompartmentValidationError(f"Invalid network_mode override: {network_mode!r}")

        hostname_mode = data.get("hostname_mode")
        if hostname_mode is not None and hostname_mode not in _VALID_FILTER_MODES:
            raise CompartmentValidationError(f"Invalid hostname_mode override: {hostname_mode!r}")

        ip_mode = data.get("ip_mode")
        if ip_mode is not None and ip_mode not in _VALID_FILTER_MODES:
            raise CompartmentValidationError(f"Invalid ip_mode override: {ip_mode!r}")

        share_net = data.get("share_net")
        if share_net is not None and not isinstance(share_net, bool):
            raise CompartmentValidationError("network.share_net must be a boolean or null")

        return cls(
            share_net=share_net,
            network_mode=network_mode,
            hostname_mode=hostname_mode,
            extra_hosts=[str(h) for h in data.get("extra_hosts", [])],
            ip_mode=ip_mode,
            extra_cidrs=[str(c) for c in data.get("extra_cidrs", [])],
            expose_ports=[int(p) for p in data.get("expose_ports", [])],
            host_ports=[int(p) for p in data.get("host_ports", [])],
        )


@dataclass
class TrackedLaunchers:
    """Launchers registered to a compartment for automatic cleanup on destroy."""

    desktop_entries: list[str] = field(default_factory=list)
    shims: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, list[str]]:
        return {
            "desktop_entries": list(self.desktop_entries),
            "shims": list(self.shims),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> TrackedLaunchers:
        if not data:
            return cls()
        if not isinstance(data, dict):
            raise CompartmentValidationError("launchers must be a JSON object")
        return cls(
            desktop_entries=[str(x) for x in data.get("desktop_entries", [])],
            shims=[str(x) for x in data.get("shims", [])],
        )


@dataclass
class Compartment:
    """A named, isolated execution compartment ("Qube")."""

    name: str
    policy: str = "untrusted"
    color: str = "blue"
    disposable: bool = False
    bound_dirs: list[BoundDirectory] = field(default_factory=list)
    env_vars: dict[str, str] = field(default_factory=dict)
    network: NetworkOverrides = field(default_factory=NetworkOverrides)
    dbus_talk: list[str] = field(default_factory=list)
    dbus_own: list[str] = field(default_factory=list)
    dbus_see: list[str] = field(default_factory=list)
    launchers: TrackedLaunchers = field(default_factory=TrackedLaunchers)
    description: str = ""
    created_at: str = field(default_factory=_now_iso)

    def __post_init__(self) -> None:
        validate_compartment_name(self.name)
        validate_compartment_color(self.color)
        if not isinstance(self.policy, str) or not self.policy.strip():
            raise CompartmentValidationError("Compartment policy must be a non-empty string")
        if not isinstance(self.disposable, bool):
            raise CompartmentValidationError("Compartment disposable flag must be a boolean")

    def get_dir(self, base_dir: Path | None = None) -> Path:
        """Return this compartment's root state directory."""
        return _resolve_base_dir(base_dir) / self.name

    def get_home_dir(self, base_dir: Path | None = None) -> Path:
        """Return this compartment's persistent home directory path."""
        return self.get_dir(base_dir) / "home"

    def get_metadata_path(self, base_dir: Path | None = None) -> Path:
        """Return path to ``compartment.json``."""
        return self.get_dir(base_dir) / "compartment.json"

    def to_dict(self) -> dict[str, Any]:
        """Serialize compartment metadata to a JSON-compatible dict."""
        return {
            "schema_version": 1,
            "name": self.name,
            "policy": self.policy,
            "color": self.color,
            "disposable": self.disposable,
            "description": self.description,
            "created_at": self.created_at,
            "bound_dirs": [
                {
                    "path": str(bd.path),
                    "readonly": bd.readonly,
                    "device": bd.device,
                }
                for bd in self.bound_dirs
            ],
            "env_vars": dict(self.env_vars),
            "network": self.network.to_dict(),
            "dbus_talk": list(self.dbus_talk),
            "dbus_own": list(self.dbus_own),
            "dbus_see": list(self.dbus_see),
            "launchers": self.launchers.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Compartment:
        """Deserialize and validate compartment metadata from a dict."""
        if not isinstance(data, dict):
            raise CompartmentValidationError("Compartment metadata must be a JSON object")

        if "name" not in data:
            raise CompartmentValidationError("Compartment metadata missing required field 'name'")

        raw_dirs = data.get("bound_dirs", [])
        if not isinstance(raw_dirs, list):
            raise CompartmentValidationError("bound_dirs must be a list")

        bound_dirs: list[BoundDirectory] = []
        for entry in raw_dirs:
            if not isinstance(entry, dict) or "path" not in entry:
                raise CompartmentValidationError(f"Invalid bound_dirs entry: {entry!r}")
            bound_dirs.append(
                BoundDirectory(
                    path=Path(entry["path"]),
                    readonly=bool(entry.get("readonly", True)),
                    device=bool(entry.get("device", False)),
                )
            )

        raw_env = data.get("env_vars", {})
        if not isinstance(raw_env, dict):
            raise CompartmentValidationError("env_vars must be a JSON object")
        env_vars = {str(k): str(v) for k, v in raw_env.items()}

        return cls(
            name=data["name"],
            policy=data.get("policy", "untrusted"),
            color=data.get("color", "blue"),
            disposable=data.get("disposable", False),
            bound_dirs=bound_dirs,
            env_vars=env_vars,
            network=NetworkOverrides.from_dict(data.get("network")),
            dbus_talk=[str(x) for x in data.get("dbus_talk", [])],
            dbus_own=[str(x) for x in data.get("dbus_own", [])],
            dbus_see=[str(x) for x in data.get("dbus_see", [])],
            launchers=TrackedLaunchers.from_dict(data.get("launchers")),
            description=str(data.get("description", "")),
            created_at=str(data.get("created_at") or _now_iso()),
        )


def get_compartment_dir(name: str, base_dir: Path | None = None) -> Path:
    """Return the validated directory path for a compartment."""
    validate_compartment_name(name)
    return _resolve_base_dir(base_dir) / name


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

    _atomic_write_json(meta_path, compartment.to_dict())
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
    _atomic_write_json(meta_path, compartment.to_dict())


def list_compartments(base_dir: Path | None = None) -> list[Compartment]:
    """Return all valid compartments sorted by name."""
    root = _resolve_base_dir(base_dir)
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


def clone_compartment(
    src_name: str,
    dst_name: str,
    *,
    copy_home: bool = True,
    base_dir: Path | None = None,
) -> Compartment:
    """Clone an existing compartment (policy, overrides, and optionally home data).

    Tracked launchers (`.desktop` entries and CLI shims) are intentionally NOT
    copied so the clone does not collide with or claim ownership of the source's
    host launcher files.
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
            shutil.copytree(src_home, dst_home, symlinks=True, dirs_exist_ok=True)

    return dst


def reset_compartment(name: str, base_dir: Path | None = None) -> None:
    """Wipe a compartment's persistent home directory while keeping its config."""
    compartment = load_compartment(name, base_dir=base_dir)
    home_dir = compartment.get_home_dir(base_dir)
    if home_dir.exists() or home_dir.is_symlink():
        _safe_rmtree(home_dir)
    if not compartment.disposable:
        home_dir.mkdir(parents=True, exist_ok=True, mode=0o700)


def destroy_compartment(
    name: str,
    *,
    base_dir: Path | None = None,
    bin_dir: Path | None = None,
    applications_dir: Path | None = None,
    icons_dir: Path | None = None,
) -> dict[str, list[str]]:
    """Destroy a compartment, removing its tracked launchers and state directory.

    Returns:
        Dict with ``removed_shims``, ``removed_desktop_entries``, ``removed_icons``,
        and ``removed_dir``.
    """
    compartment = load_compartment(name, base_dir=base_dir)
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

    from bui.core.desktop.shims import is_bui_shim

    removed_shims: list[str] = []
    for shim_name in compartment.launchers.shims:
        # Guard against path traversal in metadata
        if "/" in shim_name or "\\" in shim_name or shim_name in ("", ".", ".."):
            continue
        shim_path = bin_root / shim_name
        # Only delete verified bui-managed shims; never delete unrelated host binaries
        if shim_path.exists() and is_bui_shim(shim_path):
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
    _safe_rmtree(comp_dir)

    return {
        "removed_shims": removed_shims,
        "removed_desktop_entries": removed_desktop,
        "removed_icons": removed_icons,
        "removed_dir": [str(comp_dir)],
    }


def _resolve_sandbox_home(config: SandboxConfig) -> str:
    """Determine the target home mount point inside the sandbox."""
    uid = config._user_group.get("uid")
    username = config._user_group.get("username")
    synthetic_passwd = config._user_group.get("synthetic_passwd")

    if synthetic_passwd and username:
        return "/root" if uid == 0 else f"/home/{username}"

    custom_home = config.environment.custom_env_vars.get("HOME")
    if custom_home:
        return custom_home

    return "/home/sandbox"


def _extend_unique(target: list[Any], additions: list[Any]) -> None:
    """Append items from additions into target without duplicating existing items."""
    for item in additions:
        if item not in target:
            target.append(item)


def apply_compartment_to_config(
    config: SandboxConfig,
    compartment: Compartment,
    *,
    base_dir: Path | None = None,
) -> Path | None:
    """Apply a compartment's home mount and overrides onto a SandboxConfig.

    Replaces any base-policy overlay targeting the sandbox home directory with:
    - a ``tmpfs`` mount if ``compartment.disposable`` is True
    - a plain ``--bind`` of ``<compartment>/home`` (via ``OverlayConfig`` with
      empty ``source``) if persistent, avoiding overlayfs concurrent-mount issues.

    Returns:
        The persistent host home directory Path, or None if disposable.
    """
    home_dest = _resolve_sandbox_home(config)

    # Filter out any existing overlay targeting the home directory
    remaining_overlays = [
        ov for ov in config.overlays if ov.dest not in (home_dest, "/home/sandbox")
    ]

    host_home_dir: Path | None = None
    if compartment.disposable:
        home_overlay = OverlayConfig(source="", dest=home_dest, mode="tmpfs")
    else:
        host_home_dir = compartment.get_home_dir(base_dir)
        host_home_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        home_overlay = OverlayConfig(
            source="",
            dest=home_dest,
            mode="persistent",
            write_dir=str(host_home_dir),
        )

    config.overlays = [home_overlay, *remaining_overlays]

    # Ensure HOME env var points at the compartment home mount
    config.environment.custom_env_vars["HOME"] = home_dest

    # Apply per-compartment bound directories
    for bd in compartment.bound_dirs:
        config.bound_dirs.append(
            BoundDirectory(path=bd.path, readonly=bd.readonly, device=bd.device)
        )

    # Apply per-compartment environment variable overrides
    for key, value in compartment.env_vars.items():
        config.environment.custom_env_vars[key] = value

    # Apply per-compartment network overrides
    net = compartment.network
    nv = config._network_group._values
    if net.share_net is not None:
        config._network_group.set("share_net", net.share_net)
    if net.network_mode is not None:
        config._network_group.set("network_mode", net.network_mode)
    if net.hostname_mode is not None:
        config._network_group.set("hostname_mode", net.hostname_mode)
    if net.extra_hosts:
        _extend_unique(nv.setdefault("hostname_hosts", []), net.extra_hosts)
    if net.ip_mode is not None:
        config._network_group.set("ip_mode", net.ip_mode)
    if net.extra_cidrs:
        _extend_unique(nv.setdefault("ip_cidrs", []), net.extra_cidrs)
    if net.expose_ports:
        _extend_unique(nv.setdefault("expose_ports", []), net.expose_ports)
    if net.host_ports:
        _extend_unique(nv.setdefault("host_ports", []), net.host_ports)

    # Apply per-compartment D-Bus proxy overrides
    dv = config._desktop_group._values
    if compartment.dbus_talk:
        _extend_unique(dv.setdefault("dbus_talk", []), compartment.dbus_talk)
    if compartment.dbus_own:
        _extend_unique(dv.setdefault("dbus_own", []), compartment.dbus_own)
    if compartment.dbus_see:
        _extend_unique(dv.setdefault("dbus_see", []), compartment.dbus_see)

    return host_home_dir
