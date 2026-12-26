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

prefer_wayland = _named("prefer_wayland", UIField(
    bool, True, "opt-prefer-wayland",
    "Wayland-first", "Avoid exposing X11/XWayland when Wayland is available",
    # bwrap_args handled by group's custom to_args
))

require_wayland_security_context = _named("require_wayland_security_context", UIField(
    bool, False, "opt-require-wayland-sec",
    "Require Wayland security-context",
    "Fail closed instead of falling back to raw host Wayland socket when wp_security_context_v1 is unavailable",
    # enforced in command_execution.py at launch time
))

allow_gpu = _named("allow_gpu", UIField(
    bool, False, "opt-gpu",
    "GPU (/dev/dri)", "Selective GPU access without exposing full /dev",
    # bwrap_args handled by group's custom to_args
))

allow_audio = _named("allow_audio", UIField(
    bool, False, "opt-audio",
    "Audio (PulseAudio)", "Sound access via pulse/native socket (safe PipeWire compat)",
    # bwrap_args handled by group's custom to_args
))

allow_pipewire_raw = _named("allow_pipewire_raw", UIField(
    bool, False, "opt-pipewire-raw",
    "Raw PipeWire socket (UNSAFE)",
    "WARNING: Exposes raw pipewire-0 graph/mic/webcam control; PulseAudio socket is usually sufficient",
    # bwrap_args handled by group's custom to_args
))

bind_fonts = _named("bind_fonts", UIField(
    bool, False, "opt-fonts",
    "System fonts", "Read-only /usr/share/fonts and /etc/fonts for GUI apps",
    # bwrap_args handled by group's custom to_args
))

bind_user_config = _named("bind_user_config", UIField(
    bool, False, "opt-user-config",
    "~/.config", "App settings - use caution",
    # bwrap_args handled via bound_dirs sync in Quick Shortcuts
))
bind_user_config.shortcut_path = Path.home() / ".config"
