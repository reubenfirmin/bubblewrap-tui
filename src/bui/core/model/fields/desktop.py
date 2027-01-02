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

allow_file_chooser = UIField(
    bool, False, "opt-file-chooser",
    "Portal FileChooser (opt-in)",
    "Allow org.freedesktop.portal.FileChooser & Request.* (exposes user-selected host paths without Document Portal)",
    name="allow_file_chooser",
    # enforced in command_execution.py / dbus_proxy.py (#379)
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
    bool, True, "opt-require-wayland-sec",
    "Require Wayland security-context",
    "Fail closed instead of falling back to raw host Wayland or unisolated X11 when wp_security_context_v1 is unavailable",
    name="require_wayland_security_context",
    # enforced in command_execution.py at launch time
)

allow_x11 = UIField(
    bool, False, "opt-allow-x11",
    "Allow X11 / XWayland (UNSAFE)",
    "WARNING: Exposes /tmp/.X11-unix & ~/.Xauthority (no keylogging/input isolation)",
    name="allow_x11",
    # enforced in serializers.py & command_execution.py
)

allow_gpu = UIField(
    bool, False, "opt-gpu",
    "GPU (/dev/dri)", "Selective GPU access without exposing full /dev",
    name="allow_gpu",
    # bwrap_args handled by group's custom to_args
)

allow_audio = UIField(
    bool, False, "opt-audio",
    "Mediated PipeWire media",
    "Attach restricted PipeWire SecurityContext socket (Speaker/Camera/Mic start OFF and toggle live in bui; PulseAudio unsupported)",
    name="allow_audio",
    # bwrap_args handled by group's custom to_args
)

allow_speaker = UIField(
    bool, False, "opt-speaker",
    "Speaker (playback default)",
    "Allow audio output (Audio/Sink, no .monitor capture) by default when Global Speaker is ON",
    name="allow_speaker",
    # enforced via PipeWire SecurityContext + WirePlumber policy (#209)
)

allow_camera = UIField(
    bool, False, "opt-camera",
    "Camera (video default)",
    "Allow webcam capture (Video/Source) by default when Global Camera is ON",
    name="allow_camera",
    # enforced via PipeWire SecurityContext + WirePlumber policy (#209)
)

allow_mic = UIField(
    bool, False, "opt-mic",
    "Microphone (input default)",
    "Allow microphone capture (Audio/Source) by default when Global Mic is ON",
    name="allow_mic",
    # enforced via PipeWire SecurityContext + WirePlumber policy (#209)
)

allow_pipewire_raw = UIField(
    bool, False, "opt-pipewire-raw",
    "Raw PipeWire socket (UNSAFE)",
    "WARNING: Exposes raw pipewire-0 graph/mic/webcam control without SecurityContext",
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
