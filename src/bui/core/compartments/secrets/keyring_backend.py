"""Secret Service (``secret-tool`` / libsecret) CRUD and fail-closed purge backend (#236, #282)."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence

from bui.core.compartments.model import (
    Compartment,
    CompartmentError,
    CompartmentValidationError,
)
from bui.core.compartments.secrets.dbus_probe import (
    KEYRING_SERVICE_ATTR,
    _dbus_search_items,
    _facade_attr,
    _has_session_bus,
    _is_locked_error,
    detect_keyring_status,
)

MAX_KEYRING_SECRET_BYTES = 8192  # libsecret secret-tool store stdin buffer limit


def _require_secret_tool() -> str:
    tool = shutil.which("secret-tool")
    if not tool:
        raise CompartmentError(
            "secret-tool (libsecret) is not installed; cannot access encrypted keyring."
        )
    if not _facade_attr("_has_session_bus", _has_session_bus)():
        raise CompartmentError(
            "No D-Bus session bus available; cannot access encrypted Secret Service keyring."
        )
    return tool


def _ensure_keyring_unlocked(action: str) -> None:
    status = _facade_attr("detect_keyring_status", detect_keyring_status)()
    if status.locked:
        raise CompartmentError(f"Host keyring is locked; cannot {action}.")
    if not status.available:
        raise CompartmentError(
            f"Host Secret Service keyring unavailable; cannot {action}: {status.reason}"
        )


def _keyring_store(
    media_id: str,
    comp_name: str,
    key: str,
    value: str,
    *,
    timeout: float = 10.0,
) -> None:
    tool = _require_secret_tool()
    raw_value = value.encode("utf-8")
    if len(raw_value) > MAX_KEYRING_SECRET_BYTES:
        raise CompartmentValidationError(
            f"Secret '{key}' exceeds maximum keyring secret size ({MAX_KEYRING_SECRET_BYTES} bytes)."
        )
    label = f"bui secret {comp_name}/{key} ({media_id})"
    try:
        res = subprocess.run(
            [
                tool,
                "store",
                f"--label={label}",
                "bui.service",
                KEYRING_SERVICE_ATTR,
                "bui.media_id",
                media_id,
                "bui.key",
                key,
            ],
            input=raw_value,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise CompartmentError(f"Failed to store secret '{key}' in keyring: {e}") from e
    if res.returncode != 0:
        detail = (res.stderr or b"").decode("utf-8", errors="replace").strip()
        if _is_locked_error(detail):
            raise CompartmentError(f"Host keyring is locked; cannot store secret '{key}'.")
        raise CompartmentError(
            f"Failed to store secret '{key}' in keyring: {detail or f'exit {res.returncode}'}"
        )


def _keyring_lookup(media_id: str, key: str, *, timeout: float = 10.0) -> str | None:
    tool = _require_secret_tool()
    try:
        res = subprocess.run(
            [
                tool,
                "lookup",
                "bui.service",
                KEYRING_SERVICE_ATTR,
                "bui.media_id",
                media_id,
                "bui.key",
                key,
            ],
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise CompartmentError(f"Failed to read secret '{key}' from keyring: {e}") from e
    if res.returncode == 0:
        out = res.stdout
        return out.decode("utf-8") if isinstance(out, bytes) else out
    detail = (
        res.stderr.decode("utf-8", errors="replace")
        if isinstance(res.stderr, bytes)
        else (res.stderr or "")
    ).strip()
    if res.returncode == 1 and not detail:
        return None
    if _is_locked_error(detail):
        raise CompartmentError(f"Host keyring is locked; cannot read secret '{key}'.")
    if res.returncode == 1 and "not found" in detail.lower():
        return None
    raise CompartmentError(
        f"Failed to read secret '{key}' from keyring: {detail or f'exit {res.returncode}'}"
    )


def _keyring_clear(media_id: str, key: str, *, timeout: float = 10.0) -> None:
    tool = _require_secret_tool()
    _ensure_keyring_unlocked(f"remove secret '{key}'")
    lookup_fn = _facade_attr("_keyring_lookup", _keyring_lookup)
    search_fn = _facade_attr("_dbus_search_items", _dbus_search_items)

    unlocked_before, locked_before = search_fn(media_id, key=key, timeout=min(timeout, 5.0))
    if locked_before:
        raise CompartmentError(
            f"Cannot remove secret '{key}': {len(locked_before)} matching record(s) are in a locked "
            "keyring collection; unlock all collections and retry."
        )
    if not unlocked_before and lookup_fn(media_id, key, timeout=timeout) is None:
        return
    try:
        res = subprocess.run(
            [
                tool,
                "clear",
                "bui.service",
                KEYRING_SERVICE_ATTR,
                "bui.media_id",
                media_id,
                "bui.key",
                key,
            ],
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise CompartmentError(f"Failed to remove secret '{key}' from keyring: {e}") from e
    if res.returncode != 0:
        detail = (
            res.stderr.decode("utf-8", errors="replace")
            if isinstance(res.stderr, bytes)
            else (res.stderr or "")
        ).strip()
        if _is_locked_error(detail):
            raise CompartmentError(f"Host keyring is locked; cannot remove secret '{key}'.")
        if not (res.returncode == 1 and not detail):
            raise CompartmentError(
                f"Failed to remove secret '{key}' from keyring: {detail or f'exit {res.returncode}'}"
            )
    unlocked_after, locked_after = search_fn(media_id, key=key, timeout=min(timeout, 5.0))
    if locked_after:
        raise CompartmentError(
            f"Cannot confirm removal of secret '{key}': {len(locked_after)} locked record(s) remain."
        )
    if unlocked_after or lookup_fn(media_id, key, timeout=timeout) is not None:
        raise CompartmentError(f"Secret '{key}' still present in keyring after clear.")


def purge_compartment_keyring_secrets(
    media_id: str,
    keys: Sequence[str] = (),
    *,
    timeout: float = 10.0,
) -> None:
    """Remove all keyring secrets belonging to immutable compartment ``media_id`` (#236)."""
    tool = _require_secret_tool()
    _ensure_keyring_unlocked(f"purge secrets for '{media_id}'")
    lookup_fn = _facade_attr("_keyring_lookup", _keyring_lookup)
    clear_fn = _facade_attr("_keyring_clear", _keyring_clear)
    search_fn = _facade_attr("_dbus_search_items", _dbus_search_items)

    unlocked_before, locked_before = search_fn(media_id, timeout=min(timeout, 5.0))
    if locked_before:
        raise CompartmentError(
            f"Cannot purge keyring secrets for '{media_id}': {len(locked_before)} matching record(s) "
            "are in a locked keyring collection; unlock all collections and retry."
        )
    if not unlocked_before:
        for key in keys:
            if lookup_fn(media_id, key, timeout=timeout) is not None:
                break
        else:
            return
    try:
        res = subprocess.run(
            [
                tool,
                "clear",
                "bui.service",
                KEYRING_SERVICE_ATTR,
                "bui.media_id",
                media_id,
            ],
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise CompartmentError(f"Failed to purge keyring secrets for '{media_id}': {e}") from e
    if res.returncode != 0:
        detail = (
            res.stderr.decode("utf-8", errors="replace")
            if isinstance(res.stderr, bytes)
            else (res.stderr or "")
        ).strip()
        if _is_locked_error(detail):
            raise CompartmentError(f"Host keyring is locked; cannot purge secrets for '{media_id}'.")
        if res.returncode == 1 and not detail:
            pass
        elif keys:
            for key in keys:
                clear_fn(media_id, key, timeout=timeout)
        else:
            raise CompartmentError(
                f"Failed to purge keyring secrets for '{media_id}': {detail or f'exit {res.returncode}'}"
            )
    unlocked_after, locked_after = search_fn(media_id, timeout=min(timeout, 5.0))
    if locked_after:
        raise CompartmentError(
            f"Cannot complete keyring purge for '{media_id}': {len(locked_after)} locked record(s) remain; "
            "unlock all collections and retry."
        )
    if unlocked_after:
        raise CompartmentError(
            f"Keyring purge incomplete for '{media_id}': {len(unlocked_after)} unlocked record(s) remain."
        )
    for key in keys:
        if lookup_fn(media_id, key, timeout=timeout) is not None:
            raise CompartmentError(
                f"Keyring secret '{key}' for '{media_id}' still readable after purge."
            )


def _load_keyring_secrets(
    comp: Compartment,
    keys: Sequence[str] | None = None,
    *,
    allow_unresolved: bool = False,
) -> dict[str, str]:
    target_keys = list(dict.fromkeys(keys)) if keys is not None else list(comp.secret_keys)
    if not target_keys:
        return {}
    known = set(comp.secret_keys)
    missing = [k for k in target_keys if k not in known]
    if missing:
        raise CompartmentValidationError(
            f"Secret(s) not found in compartment '{comp.name}': {', '.join(missing)}"
        )
    if not allow_unresolved and comp.pending_keyring_unresolved_keys:
        unresolved = set(comp.pending_keyring_unresolved_keys)
        blocked = [k for k in target_keys if k in unresolved]
        if blocked:
            raise CompartmentError(
                f"Secret(s) {', '.join(blocked)} in compartment '{comp.name}' have an unresolved "
                "failed rotation in the host keyring; explicitly re-set or remove them before "
                "loading or launching."
            )
    lookup_fn = _facade_attr("_keyring_lookup", _keyring_lookup)
    secrets: dict[str, str] = {}
    for key in target_keys:
        val = lookup_fn(comp.media_id, key)
        if val is None:
            raise CompartmentError(
                f"Secret '{key}' is listed for compartment '{comp.name}' but missing from keyring."
            )
        secrets[key] = val
    return secrets
