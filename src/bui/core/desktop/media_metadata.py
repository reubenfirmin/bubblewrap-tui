"""Live ``pw-metadata`` permission writes for PipeWire mediated media controls (#209, #268, #304).

Depends strictly one-way on ``media_discovery`` (read-only probes/reader) and
``media_policy`` (readiness check). Read-only metadata helpers are re-exported
from ``media_discovery`` for backwards compatibility.
"""

from __future__ import annotations

import subprocess

from bui.core.compartments.model import validate_media_id
from bui.core.desktop import media_discovery, media_policy
from bui.core.desktop.media_discovery import (  # noqa: F401 — re-exported for callers
    BUI_MEDIA_METADATA_NAME,
    BUI_MEDIA_POLICY_VERSION,
    MEDIA_CLASSES,
    MediaPermissions,
    MediaReadError,
    MediaState,
    PipeWireMediaError,
    _validate_media_class,
    parse_media_metadata_output,
    read_media_state,
    validate_media_state_for_status,
)


def _write_and_verify_media_key(
    meta_key: str,
    *,
    media_class: str,
    enabled: bool,
    is_global: bool,
    scope_id: str,
    timeout: float = 2.0,
) -> MediaState:
    status = media_policy.check_media_policy_status()
    if not status.ready:
        raise PipeWireMediaError(status.reason)

    pw_meta = media_discovery.find_pw_metadata()
    assert pw_meta is not None
    try:
        res = subprocess.run(
            [
                pw_meta,
                "-n",
                BUI_MEDIA_METADATA_NAME,
                "0",
                meta_key,
                "1" if enabled else "0",
                "Spa:String",
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise PipeWireMediaError(f"Failed to update PipeWire media metadata: {e}") from e

    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        raise PipeWireMediaError(
            f"pw-metadata failed (exit {res.returncode})" + (f": {detail}" if detail else "")
        )

    new_state = media_discovery.read_media_state(
        timeout=timeout,
        raise_on_error=True,
    )
    if new_state.policy_version != BUI_MEDIA_POLICY_VERSION:
        raise PipeWireMediaError(
            "WirePlumber bui media policy became inactive during permission update"
        )
    actual = (
        new_state.global_perms.get(media_class)
        if is_global
        else new_state.compartment_perms(scope_id).get(media_class)
    )
    if actual != bool(enabled):
        raise PipeWireMediaError(
            f"PipeWire metadata readback mismatch for {meta_key}: "
            f"expected {'1' if enabled else '0'}, got {'1' if actual else '0'}"
        )
    return new_state


def set_global_media_permission(
    media_class: str,
    enabled: bool,
    *,
    timeout: float = 2.0,
) -> MediaState:
    """Update a Global Master media permission in PipeWire ``bui-media`` and verify readback."""
    _validate_media_class(media_class)
    return _write_and_verify_media_key(
        f"global:{media_class}",
        media_class=media_class,
        enabled=enabled,
        is_global=True,
        scope_id="global",
        timeout=timeout,
    )


def set_compartment_media_permission(
    media_id: str,
    media_class: str,
    enabled: bool,
    *,
    timeout: float = 2.0,
) -> MediaState:
    """Update a compartment media permission keyed by ``media_id`` (even if named ``'global'``)."""
    _validate_media_class(media_class)
    validate_media_id(media_id)
    return _write_and_verify_media_key(
        f"comp:{media_id}:{media_class}",
        media_class=media_class,
        enabled=enabled,
        is_global=False,
        scope_id=media_id,
        timeout=timeout,
    )


def clear_compartment_media_permissions(
    media_id: str,
    *,
    timeout: float = 2.0,
) -> None:
    """Revoke/clear all volatile ``comp:<media_id>:*`` grants from ``bui-media`` on destroy."""
    validate_media_id(media_id)
    pw_meta = media_discovery.find_pw_metadata()
    if not pw_meta:
        return
    for mclass in MEDIA_CLASSES:
        key = f"comp:{media_id}:{mclass}"
        try:
            subprocess.run(
                [pw_meta, "-d", "-n", BUI_MEDIA_METADATA_NAME, "0", key],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass


def set_media_permission(
    scope: str,
    media_class: str,
    enabled: bool,
    *,
    is_global: bool | None = None,
    timeout: float = 2.0,
) -> MediaState:
    """Update a live global or per-compartment media permission in PipeWire ``bui-media``."""
    target_global = (scope == "global") if is_global is None else bool(is_global)
    if target_global:
        return set_global_media_permission(media_class, enabled, timeout=timeout)
    return set_compartment_media_permission(scope, media_class, enabled, timeout=timeout)


def seed_compartment_media_defaults(
    compartment: str,
    defaults: MediaPermissions,
    *,
    timeout: float = 2.0,
) -> None:
    """Seed explicitly-enabled profile media defaults into ``bui-media`` if unset."""
    if not defaults.any_enabled():
        return
    validate_media_id(compartment)
    try:
        current = media_discovery.read_media_state(
            timeout=timeout,
            raise_on_error=True,
        )
    except MediaReadError:
        return
    if current.policy_version != BUI_MEDIA_POLICY_VERSION:
        return
    if compartment in current.compartments:
        return
    pw_meta = media_discovery.find_pw_metadata()
    if not pw_meta:
        return
    for mclass in MEDIA_CLASSES:
        if defaults.get(mclass):
            try:
                subprocess.run(
                    [
                        pw_meta,
                        "-n",
                        BUI_MEDIA_METADATA_NAME,
                        "0",
                        f"comp:{compartment}:{mclass}",
                        "1",
                        "Spa:String",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                pass
