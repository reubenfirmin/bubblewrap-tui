"""UIField definitions for Desktop Integration group."""

from pathlib import Path

from bui.core.model.ui_field import UIField


def _named(name: str, field: UIField) -> UIField:
    """Set the name attribute on a UIField and return it."""
    field.name = name
    return field


allow_dbus = _named("allow_dbus", UIField(
    bool, False, "opt-dbus",
    "D-Bus session (filtered)", "Filtered via xdg-dbus-proxy (portals, notifications, tray)",
    # bwrap_args handled by group's custom to_args
))

dbus_raw = _named("dbus_raw", UIField(
    bool, False, "opt-dbus-raw",
    "Raw host D-Bus (UNSAFE)", "WARNING: Unfiltered session bus allows host sandbox escape",
    # bwrap_args handled by group's custom to_args
))

allow_display = _named("allow_display", UIField(
    bool, False, "opt-display",
    "Display server", "X11/Wayland display access",
    # bwrap_args handled by group's custom to_args
))

bind_user_config = _named("bind_user_config", UIField(
    bool, False, "opt-user-config",
    "~/.config", "App settings - use caution",
    # bwrap_args handled via bound_dirs sync in Quick Shortcuts
))
bind_user_config.shortcut_path = Path.home() / ".config"
