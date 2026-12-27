"""UIField definitions for Desktop Integration group."""

from bui.core.model.ui_field import UIField
from bui.core.paths import get_xdg_config_home


allow_dbus = UIField(
    bool, False, "opt-dbus",
    "D-Bus session (filtered)", "Filtered via xdg-dbus-proxy (portals, notifications, tray)",
    name="allow_dbus",
    # bwrap_args handled by group's custom to_args
)

dbus_raw = UIField(
    bool, False, "opt-dbus-raw",
    "Raw host D-Bus (UNSAFE)", "WARNING: Unfiltered session bus allows host sandbox escape",
    name="dbus_raw",
    # bwrap_args handled by group's custom to_args
)

allow_display = UIField(
    bool, False, "opt-display",
    "Display server", "X11/Wayland display access",
    name="allow_display",
    # bwrap_args handled by group's custom to_args
)

prefer_wayland = UIField(
    bool, True, "opt-prefer-wayland",
    "Wayland-first", "Avoid exposing X11/XWayland when Wayland is available",
    name="prefer_wayland",
    # bwrap_args handled by group's custom to_args
)

require_wayland_security_context = UIField(
    bool, False, "opt-require-wayland-sec",
    "Require Wayland security-context",
    "Fail closed instead of falling back to raw host Wayland socket when wp_security_context_v1 is unavailable",
    name="require_wayland_security_context",
    # enforced in command_execution.py at launch time
)

allow_gpu = UIField(
    bool, False, "opt-gpu",
    "GPU (/dev/dri)", "Selective GPU access without exposing full /dev",
    name="allow_gpu",
    # bwrap_args handled by group's custom to_args
)

allow_audio = UIField(
    bool, False, "opt-audio",
    "Audio (PulseAudio)", "Sound access via pulse/native socket (safe PipeWire compat)",
    name="allow_audio",
    # bwrap_args handled by group's custom to_args
)

allow_pipewire_raw = UIField(
    bool, False, "opt-pipewire-raw",
    "Raw PipeWire socket (UNSAFE)",
    "WARNING: Exposes raw pipewire-0 graph/mic/webcam control; PulseAudio socket is usually sufficient",
    name="allow_pipewire_raw",
    # bwrap_args handled by group's custom to_args
)

bind_fonts = UIField(
    bool, False, "opt-fonts",
    "System fonts", "Read-only /usr/share/fonts and /etc/fonts for GUI apps",
    name="bind_fonts",
    # bwrap_args handled by group's custom to_args
)

bind_user_config = UIField(
    bool, False, "opt-user-config",
    "~/.config", "App settings - use caution",
    name="bind_user_config",
    # bwrap_args handled via bound_dirs sync in Quick Shortcuts
)
bind_user_config.shortcut_path = get_xdg_config_home()
