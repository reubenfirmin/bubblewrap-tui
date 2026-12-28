"""Centralized XDG Base Directory paths for bui.

All persistent config, state, launcher, and log locations are resolved here so
XDG environment overrides (``XDG_CONFIG_HOME``, ``XDG_STATE_HOME``,
``XDG_DATA_HOME``) are honored consistently across CLI, core, TUI, and manager.
"""

from __future__ import annotations

import os
from pathlib import Path


def _resolve_xdg_dir(env_var: str, fallback: Path) -> Path:
    """Resolve an XDG base directory, falling back per spec if unset/relative."""
    raw = os.environ.get(env_var, "").strip()
    if raw:
        candidate = Path(raw)
        if candidate.is_absolute():
            return candidate
    return fallback


def get_xdg_config_home() -> Path:
    """Return ``$XDG_CONFIG_HOME`` or ``~/.config``."""
    return _resolve_xdg_dir("XDG_CONFIG_HOME", Path.home() / ".config")


def get_xdg_state_home() -> Path:
    """Return ``$XDG_STATE_HOME`` or ``~/.local/state``."""
    return _resolve_xdg_dir("XDG_STATE_HOME", Path.home() / ".local" / "state")


def get_xdg_data_home() -> Path:
    """Return ``$XDG_DATA_HOME`` or ``~/.local/share``."""
    return _resolve_xdg_dir("XDG_DATA_HOME", Path.home() / ".local" / "share")


def get_xdg_cache_home() -> Path:
    """Return ``$XDG_CACHE_HOME`` or ``~/.cache``."""
    return _resolve_xdg_dir("XDG_CACHE_HOME", Path.home() / ".cache")


def get_config_dir() -> Path:
    """Return bui's config root (``$XDG_CONFIG_HOME/bui``)."""
    return get_xdg_config_home() / "bui"


def get_policies_dir() -> Path:
    """Return bui's policies directory (``$XDG_CONFIG_HOME/bui/policies``)."""
    return get_config_dir() / "policies"


def get_legacy_profiles_dir() -> Path:
    """Return bui's legacy 1.x/alpha profiles directory (``$XDG_CONFIG_HOME/bui/profiles``)."""
    return get_config_dir() / "profiles"


def get_profiles_dir() -> Path:
    """Backwards-compatible alias for :func:`get_policies_dir`."""
    return get_policies_dir()


def get_state_dir() -> Path:
    """Return bui's state root (``$XDG_STATE_HOME/bui``)."""
    return get_xdg_state_home() / "bui"


def get_cache_dir() -> Path:
    """Return bui's cache root (``$XDG_CACHE_HOME/bui``)."""
    return get_xdg_cache_home() / "bui"


def get_compartments_dir() -> Path:
    """Return bui's compartments root (``$XDG_STATE_HOME/bui/compartments``)."""
    return get_state_dir() / "compartments"


def get_log_file_path() -> Path:
    """Return bui's TUI log path (``$XDG_STATE_HOME/bui/bui.log``)."""
    return get_state_dir() / "bui.log"


def get_applications_dir() -> Path:
    """Return the user's XDG desktop applications directory."""
    return get_xdg_data_home() / "applications"


def get_icons_dir() -> Path:
    """Return bui's badged icons directory (``$XDG_DATA_HOME/icons/bui``)."""
    return get_xdg_data_home() / "icons" / "bui"


def get_bin_dir() -> Path:
    """Return the user's local executable shim directory (``~/.local/bin``)."""
    return Path.home() / ".local" / "bin"


__all__ = [
    "get_applications_dir",
    "get_bin_dir",
    "get_cache_dir",
    "get_compartments_dir",
    "get_config_dir",
    "get_icons_dir",
    "get_legacy_profiles_dir",
    "get_log_file_path",
    "get_policies_dir",
    "get_profiles_dir",
    "get_state_dir",
    "get_xdg_cache_home",
    "get_xdg_config_home",
    "get_xdg_data_home",
    "get_xdg_state_home",
]
