"""Live ``pw-metadata`` state store for PipeWire mediated media permissions (#209, #268)."""

from __future__ import annotations

import re
import subprocess

from bui.core.compartments.model import validate_media_id
from bui.core.desktop.media_policy import (
    BUI_MEDIA_METADATA_NAME,
    BUI_MEDIA_POLICY_VERSION,
    BUI_MEDIA_VERSION_KEY,
    MEDIA_CLASSES,
    MediaPermissions,
    MediaPolicyStatus,
    MediaReadError,
    MediaState,
    PipeWireMediaError,
    _facade_attr,
    _validate_media_class,
    check_media_policy_status,
    find_pw_metadata,
)

_META_LINE_RE = re.compile(r"key:'([^']+)'\s+value:'([^']*)'")


def parse_media_metadata_output(output: str) -> MediaState:
    """Parse ``pw-metadata -n bui-media 0`` output into a ``MediaState``."""
    state = MediaState()
    for match in _META_LINE_RE.finditer(output):
        key, value = match.group(1), match.group(2)
        if key == BUI_MEDIA_VERSION_KEY:
            state.policy_version = value
            continue
        enabled = value in ("1", "true")
        if key.startswith("global:"):
            mclass = key[len("global:") :]
            if mclass in MEDIA_CLASSES:
                state.global_perms.set(mclass, enabled)
        elif key.startswith("comp:"):
            rest = key[len("comp:") :]
            if ":" in rest:
                comp_name, mclass = rest.rsplit(":", 1)
                if mclass in MEDIA_CLASSES and comp_name:
                    perms = state.compartments.setdefault(comp_name, MediaPermissions())
                    perms.set(mclass, enabled)
    return state


def read_media_state(*, timeout: float = 2.0, raise_on_error: bool = False) -> MediaState:
    """Query live ``bui-media`` PipeWire metadata.

    When ``raise_on_error=True``, raises :class:`MediaReadError` instead of
    returning a fake empty all-OFF ``MediaState`` (#209).
    """
    pw_meta = _facade_attr("find_pw_metadata", find_pw_metadata)()
    if not pw_meta:
        if raise_on_error:
            raise MediaReadError("pw-metadata not found")
        return MediaState()
    try:
        res = subprocess.run(
            [pw_meta, "-n", BUI_MEDIA_METADATA_NAME, "0"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        if raise_on_error:
            raise MediaReadError(f"Failed to query pw-metadata: {e}") from e
        return MediaState()
    if res.returncode != 0:
        if raise_on_error:
            detail = (res.stderr or res.stdout).strip()
            raise MediaReadError(
                f"pw-metadata exited {res.returncode}" + (f": {detail}" if detail else "")
            )
        return MediaState()
    return parse_media_metadata_output(res.stdout)


def validate_media_state_for_status(status: MediaPolicyStatus, state: MediaState) -> MediaState:
    """Reject empty or version-mismatched metadata snapshots instead of showing fake Off (#234)."""
    if state.policy_version is None:
        raise MediaReadError("bui-media metadata missing policy version")
    if state.policy_version != BUI_MEDIA_POLICY_VERSION:
        raise MediaReadError(
            f"bui-media policy version mismatch (got {state.policy_version!r}, expected {BUI_MEDIA_POLICY_VERSION!r})"
        )
    if status.policy_version is not None and state.policy_version != status.policy_version:
        raise MediaReadError(
            f"bui-media policy version changed during read ({status.policy_version!r} -> {state.policy_version!r})"
        )
    return state


def _write_and_verify_media_key(
    meta_key: str,
    *,
    media_class: str,
    enabled: bool,
    is_global: bool,
    scope_id: str,
    timeout: float = 2.0,
) -> MediaState:
    status = _facade_attr("check_media_policy_status", check_media_policy_status)()
    if not status.ready:
        raise PipeWireMediaError(status.reason)

    pw_meta = _facade_attr("find_pw_metadata", find_pw_metadata)()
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

    new_state = _facade_attr("read_media_state", read_media_state)(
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
    pw_meta = _facade_attr("find_pw_metadata", find_pw_metadata)()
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
        current = _facade_attr("read_media_state", read_media_state)(
            timeout=timeout,
            raise_on_error=True,
        )
    except MediaReadError:
        return
    if current.policy_version != BUI_MEDIA_POLICY_VERSION:
        return
    if compartment in current.compartments:
        return
    pw_meta = _facade_attr("find_pw_metadata", find_pw_metadata)()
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
