"""Profile serialization for bui."""

from __future__ import annotations

import json
import logging
import re
import types
from dataclasses import fields, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Union, get_args, get_origin, get_type_hints

from bui.core.constants import MAX_UID_GID
from bui.core.model import SandboxConfig, SectionBase
from bui.core.paths import get_profiles_dir

log = logging.getLogger(__name__)


class ProfileValidationError(Exception):
    """Raised when profile validation fails."""


class ProfileError(Exception):
    """Raised when profile loading or saving fails."""


_PROFILE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


def validate_profile_name(name: str) -> str:
    """Validate a bare profile name against path traversal and unsafe characters."""
    if not isinstance(name, str):
        raise ProfileValidationError("Profile name must be a string")
    cleaned = name.strip()
    if cleaned.endswith(".json"):
        cleaned = cleaned[:-5]
    if (
        not cleaned
        or ".." in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or not _PROFILE_NAME_RE.match(cleaned)
    ):
        raise ProfileValidationError(
            f"Invalid profile name {name!r}: must start with a letter or digit, "
            "be 1-64 chars of [a-zA-Z0-9._-], and contain no path traversal ('..')."
        )
    return cleaned


def validate_config(config: SandboxConfig, profile_name: str | None = None) -> list[str]:
    """Validate a SandboxConfig and return list of warnings.

    Args:
        config: The SandboxConfig to validate
        profile_name: Optional profile name for context in error messages

    Raises ProfileValidationError for critical issues.
    Returns list of non-critical warnings.
    """
    from bui.core.desktop.dbus_proxy import DBusProxyError, validate_dbus_call_rule, validate_dbus_name
    from bui.core.validators import (
        validate_cpu_quota,
        validate_hostname,
        validate_memory_max,
        validate_tasks_max,
        validate_tmpfs_size,
        validate_username,
    )

    warnings = []
    prefix = f"Profile '{profile_name}': " if profile_name else ""

    # Enforce strict runtime field types across all persisted sections (#203)
    for section in config.persisted_sections():
        section.validate_field_types(profile_name=profile_name)

    # Validate UID/GID range (0-65535)
    if config.user.uid is not None:
        if isinstance(config.user.uid, bool) or not isinstance(config.user.uid, int) or not (0 <= config.user.uid <= MAX_UID_GID):
            raise ProfileValidationError(
                f"{prefix}Invalid UID: {config.user.uid} (must be 0-{MAX_UID_GID})"
            )

    if config.user.gid is not None:
        if isinstance(config.user.gid, bool) or not isinstance(config.user.gid, int) or not (0 <= config.user.gid <= MAX_UID_GID):
            raise ProfileValidationError(
                f"{prefix}Invalid GID: {config.user.gid} (must be 0-{MAX_UID_GID})"
            )

    # Validate username (blocks /etc/passwd newline/colon injection and /home/.. traversal)
    raw_username = config.user.username
    if raw_username:
        if not isinstance(raw_username, str) or validate_username(raw_username) is None:
            raise ProfileValidationError(f"{prefix}Invalid username: {raw_username!r}")

    # Validate custom hostname
    raw_hostname = config.hostname.custom_hostname
    if raw_hostname:
        if not isinstance(raw_hostname, str) or validate_hostname(raw_hostname) is None:
            raise ProfileValidationError(f"{prefix}Invalid hostname: {raw_hostname!r}")

    # Validate tmpfs size
    raw_tmpfs_size = config.vfs.tmpfs_size
    if raw_tmpfs_size:
        if not isinstance(raw_tmpfs_size, str) or validate_tmpfs_size(raw_tmpfs_size) is None:
            raise ProfileValidationError(f"{prefix}Invalid tmpfs_size: {raw_tmpfs_size!r}")

    # Validate systemd cgroup v2 resource limits
    for field_name, validator in (
        ("tasks_max", validate_tasks_max),
        ("memory_max", validate_memory_max),
        ("cpu_quota", validate_cpu_quota),
    ):
        raw_val = getattr(config.process, field_name)
        if raw_val:
            if not isinstance(raw_val, str) or validator(raw_val) is None:
                raise ProfileValidationError(f"{prefix}Invalid {field_name}: {raw_val!r}")

    # Validate optional explicit upstream DNS server IP (#201)
    raw_dns_server = config.network.dns_server
    if raw_dns_server:
        import ipaddress

        try:
            dns_ip = ipaddress.ip_address(raw_dns_server.strip())
        except ValueError as e:
            raise ProfileValidationError(
                f"{prefix}Invalid network.dns_server: {raw_dns_server!r} (must be an IPv4 or IPv6 address)"
            ) from e
        if dns_ip.is_loopback or dns_ip.is_unspecified or dns_ip.is_multicast:
            raise ProfileValidationError(
                f"{prefix}Invalid network.dns_server: {raw_dns_server!r} "
                "(loopback, unspecified, and multicast addresses are not allowed)"
            )

    # Validate D-Bus filter names and call rules
    for dbus_field in ("dbus_talk", "dbus_own", "dbus_see"):
        entries = getattr(config.desktop, dbus_field) or []
        if not isinstance(entries, list):
            raise ProfileValidationError(f"{prefix}{dbus_field} must be a list")
        for entry in entries:
            try:
                validate_dbus_name(entry)
            except DBusProxyError as e:
                raise ProfileValidationError(f"{prefix}{e}") from e

    dbus_call_entries = config.desktop.dbus_call or []
    if not isinstance(dbus_call_entries, list):
        raise ProfileValidationError(f"{prefix}dbus_call must be a list")
    for entry in dbus_call_entries:
        try:
            validate_dbus_call_rule(entry)
        except DBusProxyError as e:
            raise ProfileValidationError(f"{prefix}{e}") from e

    # Validate dev_mode is a known value
    valid_dev_modes = {"none", "minimal", "full"}
    if config.vfs.dev_mode not in valid_dev_modes:
        warnings.append(
            f"Unknown dev_mode '{config.vfs.dev_mode}', defaulting to 'minimal'"
        )
        config.vfs.dev_mode = "minimal"

    # Validate overlay configs (#202: preserve copy-on-write RAM 'overlay' mode)
    for i, overlay in enumerate(config.overlays):
        if overlay.mode not in ("tmpfs", "overlay", "persistent"):
            warnings.append(f"Overlay {i}: unknown mode '{overlay.mode}', using 'tmpfs'")
            overlay.mode = "tmpfs"
        # Validate write_dir doesn't conflict with source/dest (would cause issues)
        # Note: persistent overlays without write_dir are valid - compartments bind
        # their persistent home/overlay dir there at runtime, while ad-hoc profile
        # runs convert unbacked overlays to in-memory tmpfs/overlay mounts.
        if overlay.mode == "persistent" and overlay.write_dir:
            src = Path(overlay.source).resolve() if overlay.source else None
            dest = Path(overlay.dest).resolve() if overlay.dest else None
            write = Path(overlay.write_dir).resolve()
            if src and write == src:
                raise ProfileValidationError(
                    f"Overlay {i}: write_dir cannot be same as source"
                )
            if dest and write == dest:
                raise ProfileValidationError(
                    f"Overlay {i}: write_dir cannot be same as mount point"
                )

    # Strictly validate all bound directories (types + incompatible flag combos) (#203)
    from bui.core.model.bound_directory import BoundDirectory

    for i, bd in enumerate(config.bound_dirs):
        if not isinstance(bd, BoundDirectory):
            raise ProfileValidationError(
                f"{prefix}bound_dirs[{i}] must be a BoundDirectory, got {type(bd).__name__}"
            )
        try:
            bd.validate()
        except ValueError as e:
            raise ProfileValidationError(f"{prefix}bound_dirs[{i}]: {e}") from e

    # Warn about non-existent bound directories (don't fail - they might be created later)
    for bd in config.bound_dirs:
        if not bd.path.exists():
            warnings.append(f"Bound directory does not exist: {bd.path}")

    # Warn about VFS conflicts
    for bd in config.bound_dirs:
        resolved = bd.path.resolve()
        if resolved == Path("/proc") and config.vfs.mount_proc:
            warnings.append("/proc bound directory conflicts with VFS /proc option")
        if resolved == Path("/tmp") and config.vfs.mount_tmp:
            warnings.append("/tmp bound directory conflicts with VFS /tmp option")

    return warnings

# Default profiles directory
BUI_PROFILES_DIR = get_profiles_dir()

# Fields excluded from profile JSON (system_paths is UI-only, derived from bound_dirs)
EXCLUDE_FIELDS = {"command", "system_paths", "runtime_bindings"}

# Section attribute names on SandboxConfig mapped to their typed section attributes
_SECTION_ATTRS = (
    "vfs",
    "user",
    "namespace",
    "hostname",
    "process",
    "network",
    "desktop",
    "environment",
)


def serialize(obj: Any) -> dict | list | str | int | float | bool | None:
    """Recursively serialize a config object to JSON-compatible dict."""
    if isinstance(obj, SandboxConfig):
        result: dict[str, Any] = {
            "bound_dirs": serialize(obj.bound_dirs),
            "overlays": serialize(obj.overlays),
            "drop_caps": serialize(obj.drop_caps),
        }
        for section in obj.persisted_sections():
            result[section.wire_key] = {"_values": serialize(section.to_dict())}
        return result

    if isinstance(obj, SectionBase):
        return {"_values": serialize(obj.to_dict())}

    if is_dataclass(obj) and not isinstance(obj, type):
        result = {}
        for f in fields(obj):
            if f.name in EXCLUDE_FIELDS:
                continue
            result[f.name] = serialize(getattr(obj, f.name))
        return result

    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, set):
        return list(obj)
    if isinstance(obj, list):
        return [serialize(v) for v in obj]
    if isinstance(obj, dict):
        return {k: serialize(v) for k, v in obj.items()}
    return obj


def deserialize(cls: type, data: dict, **overrides) -> Any:
    """Deserialize a dict into a config instance."""
    if not isinstance(data, dict):
        raise ProfileValidationError(f"Expected JSON object for {cls.__name__}, got {type(data).__name__}")

    if cls is SandboxConfig:
        return _deserialize_sandbox_config(data, **overrides)

    if is_dataclass(cls):
        hints = get_type_hints(cls)
        kwargs = {}
        for f in fields(cls):
            if f.name in overrides:
                kwargs[f.name] = overrides[f.name]
                continue
            if f.name not in data:
                continue
            kwargs[f.name] = _deserialize_value(data[f.name], hints.get(f.name), field_name=f"{cls.__name__}.{f.name}")
        try:
            return cls(**kwargs)
        except ValueError as e:
            raise ProfileValidationError(str(e)) from e

    raise ValueError(f"Cannot deserialize {cls}")


def _deserialize_value(value: Any, field_type: Any, *, field_name: str = "value") -> Any:
    """Deserialize a value based on its type hint with strict scalar/container checks."""
    origin = get_origin(field_type)
    args = get_args(field_type)

    if value is None:
        if field_type is None or field_type is Any:
            return None
        if origin in (Union, types.UnionType) and type(None) in args:
            return None
        raise ProfileValidationError(f"Field '{field_name}' cannot be null")

    if origin in (Union, types.UnionType) and args:
        non_none = [a for a in args if a is not type(None)]
        if len(non_none) == 1:
            return _deserialize_value(value, non_none[0], field_name=field_name)

    if field_type is bool:
        if not isinstance(value, bool):
            raise ProfileValidationError(
                f"Field '{field_name}' must be a boolean, got {type(value).__name__} ({value!r})"
            )
        return value

    if field_type is int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ProfileValidationError(
                f"Field '{field_name}' must be an integer, got {type(value).__name__} ({value!r})"
            )
        return value

    if field_type is str:
        if not isinstance(value, str):
            raise ProfileValidationError(
                f"Field '{field_name}' must be a string, got {type(value).__name__} ({value!r})"
            )
        return value

    if field_type is not None and isinstance(field_type, type) and issubclass(field_type, Enum):
        try:
            return field_type(value)
        except ValueError as e:
            raise ProfileValidationError(f"Invalid enum value for '{field_name}': {value!r}") from e

    if origin is list and args:
        if not isinstance(value, list):
            raise ProfileValidationError(
                f"Field '{field_name}' must be a list, got {type(value).__name__}"
            )
        item_type = args[0]
        if is_dataclass(item_type):
            return [deserialize(item_type, v) for v in value]
        if item_type is Path:
            out: list[Path] = []
            for v in value:
                if not isinstance(v, (str, Path)):
                    raise ProfileValidationError(f"Field '{field_name}' entries must be path strings")
                out.append(Path(v))
            return out
        return [_deserialize_value(v, item_type, field_name=f"{field_name}[]") for v in value]

    if origin is set:
        if not isinstance(value, (list, set)):
            raise ProfileValidationError(
                f"Field '{field_name}' must be a list/set, got {type(value).__name__}"
            )
        if args:
            return {_deserialize_value(v, args[0], field_name=f"{field_name}[]") for v in value}
        return set(value)

    if field_type is Path:
        if not isinstance(value, (str, Path)):
            raise ProfileValidationError(
                f"Field '{field_name}' must be a path string, got {type(value).__name__}"
            )
        return Path(value)

    if is_dataclass(field_type):
        return deserialize(field_type, value)

    return value


class Profile:
    """Handles saving and loading sandbox profiles."""

    def __init__(self, path: Path):
        self.path = path

    @property
    def name(self) -> str:
        """Get the profile name (filename without extension)."""
        return self.path.stem

    def save(self, config: SandboxConfig) -> None:
        """Save config to profile file."""
        data = serialize(config)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(data, indent=2))
        except OSError as e:
            raise ProfileError(f"Failed to save profile to {self.path}: {e}") from e

    def load(self, command: list[str]) -> tuple[SandboxConfig, list[str]]:
        """Load profile and create config with given command.

        Returns:
            Tuple of (config, warnings) where warnings is a list of non-critical issues.

        Raises:
            ProfileError: For file read or JSON parse failures.
            ProfileValidationError: For critical validation failures.
        """
        try:
            data = json.loads(self.path.read_text())
        except json.JSONDecodeError as e:
            raise ProfileError(f"Corrupted profile {self.path}: {e}") from e
        except OSError as e:
            raise ProfileError(f"Failed to read profile {self.path}: {e}") from e
        config = deserialize(SandboxConfig, data, command=command)
        warnings = validate_config(config, profile_name=self.name)
        return config, warnings

    def delete(self) -> None:
        """Delete the profile file."""
        self.path.unlink()

    @classmethod
    def list_profiles(cls, directory: Path) -> list["Profile"]:
        """List all profiles in a directory."""
        if not directory.exists():
            return []
        return [cls(p) for p in sorted(directory.glob("*.json"))]


def _deserialize_sandbox_config(data: dict, **overrides) -> SandboxConfig:
    """Deserialize a ``SandboxConfig`` from JSON dict data.

    Accepts both the canonical on-disk wire format (``{"_vfs_group": {"_values": ...}}``)
    and flat section keys (``{"vfs": {...}}``).
    """
    hints = get_type_hints(SandboxConfig)
    top_fields = {"command", "bound_dirs", "overlays", "drop_caps"}
    kwargs: dict[str, Any] = {}

    for f in fields(SandboxConfig):
        if f.name not in top_fields:
            continue
        if f.name in overrides:
            kwargs[f.name] = overrides[f.name]
            continue
        if f.name not in data:
            continue
        kwargs[f.name] = _deserialize_value(data[f.name], hints.get(f.name), field_name=f.name)

    config = SandboxConfig(**kwargs)
    _restore_group_values(config, data)
    return config


def _restore_group_values(config: SandboxConfig, data: dict) -> None:
    """Restore typed section values from serialized profile data."""
    for attr in _SECTION_ATTRS:
        section: SectionBase = getattr(config, attr)
        raw = None
        matched_key = None
        for key in (section.wire_key, attr, section.section_name):
            if key in data:
                matched_key = key
                raw = data[key]
                break
        if matched_key is None:
            continue
        if not isinstance(raw, dict):
            raise ProfileValidationError(
                f"Section '{matched_key}' must be a JSON object, got {type(raw).__name__}"
            )
        if "_values" in raw:
            if not isinstance(raw["_values"], dict):
                raise ProfileValidationError(
                    f"Section '{matched_key}._values' must be a JSON object, "
                    f"got {type(raw['_values']).__name__}"
                )
            values = raw["_values"]
        else:
            values = raw
        section.apply_dict(values)
