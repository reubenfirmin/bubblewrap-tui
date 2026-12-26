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

log = logging.getLogger(__name__)

from bui.core.constants import MAX_UID_GID
from bui.core.model import BoundDirectory, OverlayConfig, SandboxConfig
from bui.core.model.config_group import ConfigGroup
from bui.core.model.ui_field import ConfigBase, Field, UIField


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

    # Validate UID/GID range (0-65535)
    if config.user.uid is not None:
        if not (0 <= config.user.uid <= MAX_UID_GID):
            raise ProfileValidationError(
                f"{prefix}Invalid UID: {config.user.uid} (must be 0-{MAX_UID_GID})"
            )

    if config.user.gid is not None:
        if not (0 <= config.user.gid <= MAX_UID_GID):
            raise ProfileValidationError(
                f"{prefix}Invalid GID: {config.user.gid} (must be 0-{MAX_UID_GID})"
            )

    # Validate username (blocks /etc/passwd newline/colon injection and /home/.. traversal)
    raw_username = config._user_group.get("username")
    if raw_username:
        if not isinstance(raw_username, str) or validate_username(raw_username) is None:
            raise ProfileValidationError(f"{prefix}Invalid username: {raw_username!r}")

    # Validate custom hostname
    raw_hostname = config._hostname_group.get("custom_hostname")
    if raw_hostname:
        if not isinstance(raw_hostname, str) or validate_hostname(raw_hostname) is None:
            raise ProfileValidationError(f"{prefix}Invalid hostname: {raw_hostname!r}")

    # Validate tmpfs size
    raw_tmpfs_size = config._vfs_group.get("tmpfs_size")
    if raw_tmpfs_size:
        if not isinstance(raw_tmpfs_size, str) or validate_tmpfs_size(raw_tmpfs_size) is None:
            raise ProfileValidationError(f"{prefix}Invalid tmpfs_size: {raw_tmpfs_size!r}")

    # Validate systemd cgroup v2 resource limits
    for field_name, validator in (
        ("tasks_max", validate_tasks_max),
        ("memory_max", validate_memory_max),
        ("cpu_quota", validate_cpu_quota),
    ):
        raw_val = config._process_group.get(field_name)
        if raw_val:
            if not isinstance(raw_val, str) or validator(raw_val) is None:
                raise ProfileValidationError(f"{prefix}Invalid {field_name}: {raw_val!r}")

    # Validate D-Bus filter names and call rules
    for dbus_field in ("dbus_talk", "dbus_own", "dbus_see"):
        entries = config._desktop_group.get(dbus_field) or []
        if not isinstance(entries, list):
            raise ProfileValidationError(f"{prefix}{dbus_field} must be a list")
        for entry in entries:
            try:
                validate_dbus_name(entry)
            except DBusProxyError as e:
                raise ProfileValidationError(f"{prefix}{e}") from e

    dbus_call_entries = config._desktop_group.get("dbus_call") or []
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

    # Validate overlay configs
    for i, overlay in enumerate(config.overlays):
        if overlay.mode not in ("tmpfs", "persistent"):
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
BUI_PROFILES_DIR = Path.home() / ".config" / "bui" / "profiles"

# Fields to exclude from profile serialization
# _system_paths_group is UI-only state - checkbox values are derived from bound_dirs
EXCLUDE_FIELDS = {"command", "_system_paths_group", "runtime_bindings"}


def _has_ui_fields(obj: Any) -> bool:
    """Check if an object uses UIField/Field descriptors."""
    cls = obj if isinstance(obj, type) else type(obj)
    return hasattr(cls, "_ui_fields") or hasattr(cls, "_data_fields")


def _get_all_fields(cls: type) -> dict[str, UIField | Field]:
    """Get all UIField and Field descriptors from a class."""
    result = {}
    if hasattr(cls, "_ui_fields"):
        result.update(cls._ui_fields)
    if hasattr(cls, "_data_fields"):
        result.update(cls._data_fields)
    return result


def serialize(obj: Any) -> dict | list | str | int | float | bool | None:
    """Recursively serialize a config object to JSON-compatible dict."""
    # Handle ConfigGroup objects - only serialize their _values
    if isinstance(obj, ConfigGroup):
        return {"_values": serialize(obj._values)}

    # Handle UIField-based classes
    if _has_ui_fields(obj) and not isinstance(obj, type):
        result = {}
        for name, field in _get_all_fields(type(obj)).items():
            if name in EXCLUDE_FIELDS:
                continue
            value = getattr(obj, name)
            result[name] = serialize(value)
        return result

    # Handle dataclasses (for BoundDirectory, OverlayConfig, SandboxConfig)
    if is_dataclass(obj) and not isinstance(obj, type):
        result = {}
        for f in fields(obj):
            if f.name in EXCLUDE_FIELDS:
                continue
            value = getattr(obj, f.name)
            result[f.name] = serialize(value)
        return result

    # Handle other types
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
    # Handle SandboxConfig specially to restore group values
    if cls is SandboxConfig:
        config = _deserialize_sandbox_config(data, **overrides)
        return config

    # Handle UIField-based classes
    if hasattr(cls, "_ui_fields") or hasattr(cls, "_data_fields"):
        kwargs = {}
        all_fields = _get_all_fields(cls)

        for name, field in all_fields.items():
            if name in overrides:
                kwargs[name] = overrides[name]
                continue
            if name not in data:
                continue

            value = data[name]
            kwargs[name] = _deserialize_field_value(value, field)

        return cls(**kwargs)

    # Handle dataclasses
    if is_dataclass(cls):
        hints = get_type_hints(cls)
        kwargs = {}

        for f in fields(cls):
            if f.name in overrides:
                kwargs[f.name] = overrides[f.name]
                continue
            if f.name not in data:
                continue

            value = data[f.name]
            field_type = hints.get(f.name)
            kwargs[f.name] = _deserialize_value(value, field_type)

        return cls(**kwargs)

    raise ValueError(f"Cannot deserialize {cls}")


def _deserialize_field_value(value: Any, field: UIField | Field) -> Any:
    """Deserialize a value based on a UIField/Field's type."""
    if value is None:
        return None

    field_type = field.type_

    # Handle set
    if field_type == set:
        return set(value) if value else set()

    # Handle dict
    if field_type == dict:
        return value if value else {}

    # Handle Path
    if field_type == Path:
        return Path(value)

    # Handle nested UIField-based class
    if hasattr(field_type, "_ui_fields") or hasattr(field_type, "_data_fields"):
        return deserialize(field_type, value)

    # Handle nested dataclass
    if is_dataclass(field_type):
        return deserialize(field_type, value)

    return value


def _deserialize_value(value: Any, field_type: type) -> Any:
    """Deserialize a value based on its type hint (for dataclasses)."""
    if value is None:
        return None

    origin = get_origin(field_type)
    args = get_args(field_type)

    # Handle Optional[X] / X | None
    if origin in (Union, types.UnionType) and args:
        non_none = [a for a in args if a is not type(None)]
        if len(non_none) == 1:
            return _deserialize_value(value, non_none[0])

    # Handle Enum types
    if field_type is not None and isinstance(field_type, type) and issubclass(field_type, Enum):
        return field_type(value)

    # Handle ConfigGroup - don't deserialize here, handled specially in SandboxConfig
    if field_type is ConfigGroup:
        return None  # Will be reconstructed by SandboxConfig.__post_init__

    # Handle list[X]
    if origin is list and args:
        item_type = args[0]
        if is_dataclass(item_type):
            return [deserialize(item_type, v) for v in value]
        if _has_ui_fields(item_type):
            return [deserialize(item_type, v) for v in value]
        if item_type is Path:
            return [Path(v) for v in value]
        return value

    # Handle set[X]
    if origin is set:
        return set(value)

    # Handle Path
    if field_type is Path:
        return Path(value)

    # Handle nested dataclass
    if is_dataclass(field_type):
        return deserialize(field_type, value)

    # Handle nested UIField-based class
    if _has_ui_fields(field_type):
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
    """Deserialize a SandboxConfig from data."""
    hints = get_type_hints(SandboxConfig)
    kwargs = {}

    for f in fields(SandboxConfig):
        if f.name in overrides:
            kwargs[f.name] = overrides[f.name]
            continue
        if f.name not in data:
            continue
        # Skip group fields - they'll be restored separately
        if f.name.startswith("_") and f.name.endswith("_group"):
            continue

        value = data[f.name]
        field_type = hints.get(f.name)
        kwargs[f.name] = _deserialize_value(value, field_type)

    config = SandboxConfig(**kwargs)
    _restore_group_values(config, data)
    return config


def _restore_group_values(config: SandboxConfig, data: dict) -> None:
    """Restore ConfigGroup values from serialized data."""
    # Note: _system_paths_group is NOT restored - it's UI-only state
    # Checkbox states are derived from bound_dirs when loading a profile
    group_fields = [
        ("_vfs_group", config._vfs_group),
        ("_user_group", config._user_group),
        ("_isolation_group", config._isolation_group),
        ("_hostname_group", config._hostname_group),
        ("_process_group", config._process_group),
        ("_network_group", config._network_group),
        ("_desktop_group", config._desktop_group),
        ("_environment_group", config._environment_group),
    ]

    for field_name, group in group_fields:
        if field_name in data and isinstance(data[field_name], dict):
            group_data = data[field_name]
            if "_values" in group_data:
                for key, value in group_data["_values"].items():
                    # Handle sets (serialized as lists)
                    if isinstance(value, list) and key in ("keep_env_vars", "unset_env_vars"):
                        value = set(value)
                    # For lists, mutate in-place to preserve shared references
                    # (UI widgets may hold the same list object)
                    existing = group._values.get(key)
                    if isinstance(existing, list) and isinstance(value, list):
                        existing.clear()
                        existing.extend(value)
                    else:
                        group.set(key, value)
