"""Shared PipeWire media mixer formatting and setup helpers for Manager TUI (#209)."""

from __future__ import annotations

from rich.text import Text

from bui.core.desktop.pipewire_media import (
    MEDIA_CLASSES,
    MediaPermissions,
    MediaPolicyStatus,
    MediaState,
)

MEDIA_ICONS: dict[str, str] = {
    "speaker": "🔊",
    "camera": "📷",
    "mic": "🎤",
}

MEDIA_LABELS: dict[str, str] = {
    "speaker": "Speaker",
    "camera": "Camera",
    "mic": "Mic",
}


def format_media_button(
    media_class: str,
    *,
    ready: bool,
    enabled: bool,
    effective: bool | None = None,
    unknown: bool = False,
) -> tuple[str, str]:
    """Return ``(button_label, button_variant)`` for a media mixer toggle button.

    Never renders an active-looking ``Off`` state when WirePlumber enforcement
    is not verified active or when live metadata readback failed (#209).
    """
    icon = MEDIA_ICONS[media_class]
    if not ready:
        return f"{icon} Setup", "default"
    if unknown:
        return f"{icon} ?", "warning"
    if not enabled:
        return f"{icon} Off", "default"
    if effective is False:
        return f"{icon} Muted", "warning"
    return f"{icon} ON", "success"


def format_media_cell(
    perms: MediaPermissions,
    effective: MediaPermissions,
    *,
    ready: bool,
    unknown: bool = False,
    media_mode: str = "none",
) -> Text:
    """Render compact per-compartment media indicator for the dashboard table."""
    if media_mode == "mixed":
        return Text("⚠ MIXED", style="bold #EF4444")
    if media_mode == "raw":
        return Text("⚠ RAW", style="bold #EF4444")
    if not ready:
        return Text("—", style="dim")
    if unknown:
        return Text("?", style="bold #F59E0B")
    text = Text()
    for idx, mclass in enumerate(MEDIA_CLASSES):
        if idx > 0:
            text.append(" ")
        icon = MEDIA_ICONS[mclass]
        if effective.get(mclass):
            text.append(icon, style="bold #22C55E")
        elif perms.get(mclass):
            text.append(icon, style="#F59E0B")
        else:
            text.append(icon, style="dim")
    return text


def format_global_hint(
    status: MediaPolicyStatus,
    state: MediaState | None,
    *,
    read_error: str | None = None,
    media_mode: str = "none",
) -> str:
    """Render concise global master status hint for the Inspector media bar."""
    mode_warn = ""
    if media_mode == "mixed":
        mode_warn = "  |  ⚠ Mixed raw+mediated PipeWire instances"
    elif media_mode == "raw":
        mode_warn = "  |  ⚠ Raw PipeWire (unrestricted)"
    if not status.ready:
        return f"Enforcement inactive: {status.reason}{mode_warn}"
    if state is None or read_error:
        detail = read_error or "read failed"
        return f"State unknown ({detail}){mode_warn}"
    parts = []
    for mclass in MEDIA_CLASSES:
        icon = MEDIA_ICONS[mclass]
        on = state.global_perms.get(mclass)
        parts.append(f"{icon} {'ON' if on else 'Off'}")
    return f"Master: {'  '.join(parts)}{mode_warn}"


def can_offer_wireplumber_setup(status: MediaPolicyStatus) -> bool:
    """Return True if host prerequisites exist and installing/reloading the policy can succeed."""
    return (
        status.pipewire_available
        and status.pw_container_available
        and status.pw_metadata_available
        and status.wireplumber_supported
        and not status.policy_active
    )


SETUP_CONFIRM_TITLE = "Enable PipeWire Media Controls?"
SETUP_CONFIRM_BODY = (
    "Install bui's WirePlumber 0.5.15+ media policy into ~/.config/wireplumber/ and restart "
    "wireplumber.service? Active host audio will briefly blip once (~1s). "
    "All Speaker, Camera, and Mic toggles start OFF and reset on reboot."
)
