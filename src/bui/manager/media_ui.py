"""PipeWire state and media indicators shared by the dashboard and inspector."""

from __future__ import annotations

from typing import NamedTuple

from rich.text import Text

from bui.core.desktop.pipewire_media import (
    MEDIA_CLASSES,
    MediaPermissions,
    MediaPolicyStatus,
    MediaReadError,
    MediaState,
    check_media_policy_status,
    read_media_state,
    validate_media_state_for_status,
)

# Pure 1-cell ASCII indicators so Rich cell_len matches every terminal emulator.
MEDIA_ICONS = {"speaker": "S", "camera": "C", "mic": "M"}
MEDIA_LABELS = {"speaker": "Speaker", "camera": "Camera", "mic": "Microphone"}


class MediaSnapshot(NamedTuple):
    status: MediaPolicyStatus
    state: MediaState | None
    error: str | None = None


def read_media_snapshot() -> MediaSnapshot:
    """Derive readiness and permissions from one validated metadata snapshot (#234)."""
    status = check_media_policy_status()
    if not status.ready:
        # Distinguish an unconfigured host (policy files not installed or missing
        # PipeWire/WirePlumber prerequisites) from installed policy whose live
        # metadata is missing, version-mismatched, or unreadable (#234).
        err: str | None = None
        if status.policy_files_installed and (
            status.pipewire_available
            and status.pw_container_available
            and status.pw_metadata_available
            and status.wireplumber_supported
        ):
            err = status.read_error or status.reason
        return MediaSnapshot(status, None, err)
    try:
        state = status.state if status.state is not None else read_media_state(raise_on_error=True)
        return MediaSnapshot(status, validate_media_state_for_status(status, state))
    except MediaReadError as exc:
        return MediaSnapshot(status, None, str(exc))


def format_media_cell(
    perms: MediaPermissions,
    effective: MediaPermissions,
    *,
    ready: bool,
    unknown: bool = False,
    media_mode: str = "none",
) -> Text:
    """Keep all three devices visible even before setup."""
    if media_mode == "mixed":
        return Text("⚠ MIXED", style="bold #EF4444")
    if media_mode == "raw":
        return Text("⚠ RAW", style="bold #EF4444")
    if unknown:
        return Text("?", style="bold #F59E0B")
    text = Text()
    for idx, mclass in enumerate(MEDIA_CLASSES):
        if idx:
            text.append(" ")
        style = "#8993A4"
        if ready and effective.get(mclass):
            style = "bold #22C55E"
        elif ready and perms.get(mclass):
            style = "#F59E0B"
        text.append(MEDIA_ICONS[mclass], style=style)
    return text


def can_offer_wireplumber_setup(status: MediaPolicyStatus) -> bool:
    """Return True if host prerequisites exist and installing/reloading the policy can succeed."""
    return (
        status.pipewire_available
        and status.pw_container_available
        and status.pw_metadata_available
        and status.wireplumber_supported
        and not status.policy_active
        and not (status.policy_files_installed and status.read_error)
    )
