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
) -> tuple[str, str]:
    """Return ``(button_label, button_variant)`` for a media mixer toggle button.

    Never renders an active-looking ``Off`` state when WirePlumber enforcement
    is not verified active (fail-closed UI, #209).
    """
    icon = MEDIA_ICONS[media_class]
    if not ready:
        return f"{icon} Setup", "default"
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
) -> Text:
    """Render compact 3-icon per-compartment media indicator for the dashboard table."""
    if not ready:
        return Text("—", style="dim")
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


def format_global_hint(status: MediaPolicyStatus, state: MediaState) -> str:
    """Render concise global master status hint for the Inspector media bar."""
    if not status.ready:
        return f"Enforcement inactive: {status.reason}"
    parts = []
    for mclass in MEDIA_CLASSES:
        icon = MEDIA_ICONS[mclass]
        on = state.global_perms.get(mclass)
        parts.append(f"{icon} {'ON' if on else 'Off'}")
    return f"Master: {'  '.join(parts)}"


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
