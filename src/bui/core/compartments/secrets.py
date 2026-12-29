"""Per-compartment secrets storage: Secret Service keyring and legacy ``secrets.env`` (#236).

Secrets are stored separately from ``compartment.json`` either in the host's
encrypted Secret Service keyring (via ``secret-tool`` / ``libsecret``, keyed by
immutable ``media_id``) or in a private ``secrets.env`` file (mode ``0600``).

At launch time, selected values are delivered into the sandbox via an
in-memory anonymous descriptor (``memfd``) or one-shot ``SCM_RIGHTS`` handoff
to ``--perms 0600 --file FD /run/bui-secrets.env`` and unlinked before
``exec "$@"`` — leaving zero plaintext secret files on disk and never exposing
values in ``bwrap`` argv, ``/proc/<pid>/cmdline``, logs, or banners.
"""

from __future__ import annotations

import fcntl
import os
import re
import shlex
import shutil
import subprocess
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from bui.core.compartments.model import (
    VALID_SECRETS_BACKENDS,
    Compartment,
    CompartmentError,
    CompartmentNotFoundError,
    CompartmentValidationError,
    get_compartment_dir,
)
from bui.core.compartments.storage import compartment_lock_if_unheld, load_compartment
from bui.core.fileutils import atomic_write_json, write_file_atomic

SECRETS_FILENAME = "secrets.env"
SANDBOX_SECRETS_PATH = "/run/bui-secrets.env"
SANDBOX_SECRETS_MEMFD_SENTINEL = "__BUI_SECRETS_MEMFD__"
KEYRING_SERVICE_ATTR = "bui-secrets"
MAX_KEYRING_SECRET_BYTES = 8192  # libsecret secret-tool store stdin buffer limit
_SECRET_SERVICE_DEST = "org.freedesktop.secrets"
_SECRET_DEFAULT_COLLECTION_PATH = "/org/freedesktop/secrets/aliases/default"
_SECRET_COLLECTION_IFACE = "org.freedesktop.Secret.Collection"

_SECRET_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RESERVED_SECRET_KEYS = frozenset({
    "PATH",
    "HOME",
    "SHELL",
    "IFS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_ORIGIN_PATH",
    "LD_DYNAMIC_WEAK",
    "ENV",
    "BASH_ENV",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "NODE_OPTIONS",
    "PERL5OPT",
    "RUBYOPT",
    "BUI_COMPARTMENT",
    "BUI_COLOR",
})


@dataclass(frozen=True)
class KeyringStatus:
    """Availability and lock status of the host Secret Service keyring."""

    available: bool
    ready: bool
    locked: bool
    tool_path: str | None
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {
            "available": self.available,
            "ready": self.ready,
            "locked": self.locked,
            "tool_path": self.tool_path,
            "reason": self.reason,
        }


def _has_session_bus() -> bool:
    if os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return True
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg and (Path(xdg) / "bus").exists():
        return True
    return False


def _is_locked_error(text: str) -> bool:
    lower = text.lower()
    return any(tok in lower for tok in ("locked", "unlock", "prompt", "user cancelled", "dismissed"))


def _probe_secret_service_locked(*, timeout: float = 2.0) -> tuple[bool, bool, str]:
    """Query Secret Service default collection ``Locked`` property via D-Bus without decrypting secrets (#236).

    Returns ``(service_available, is_locked, diagnostic_reason)``.
    """
    busctl = shutil.which("busctl")
    gdbus = shutil.which("gdbus")
    dbus_send = shutil.which("dbus-send")

    if busctl:
        cmd = [
            busctl,
            "--user",
            "get-property",
            _SECRET_SERVICE_DEST,
            _SECRET_DEFAULT_COLLECTION_PATH,
            _SECRET_COLLECTION_IFACE,
            "Locked",
        ]
    elif gdbus:
        cmd = [
            gdbus,
            "call",
            "--session",
            "--dest",
            _SECRET_SERVICE_DEST,
            "--object-path",
            _SECRET_DEFAULT_COLLECTION_PATH,
            "--method",
            "org.freedesktop.DBus.Properties.Get",
            _SECRET_COLLECTION_IFACE,
            "Locked",
        ]
    elif dbus_send:
        cmd = [
            dbus_send,
            "--session",
            "--print-reply=literal",
            f"--dest={_SECRET_SERVICE_DEST}",
            _SECRET_DEFAULT_COLLECTION_PATH,
            "org.freedesktop.DBus.Properties.Get",
            f"string:{_SECRET_COLLECTION_IFACE}",
            "string:Locked",
        ]
    else:
        return False, False, "No D-Bus CLI probe tool (busctl/gdbus/dbus-send) found on host"

    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as e:
        return False, False, f"Secret Service D-Bus probe failed: {e}"

    if res.returncode != 0:
        err = (res.stderr or "").strip()
        if _is_locked_error(err):
            return True, True, "Host Secret Service keyring is locked"
        # Sanitize to a short diagnostic without echoing stdout
        first_line = err.splitlines()[0][:200] if err else f"exit {res.returncode}"
        return False, False, f"Secret Service keyring unavailable: {first_line}"

    out = (res.stdout or "").strip().lower()
    if re.search(r"\btrue\b", out):
        return True, True, "Host Secret Service keyring is locked"
    if re.search(r"\bfalse\b", out):
        return True, False, "Host Secret Service keyring is ready"
    return False, False, "Secret Service returned unexpected Locked property response"


def detect_keyring_status(*, timeout: float = 2.0) -> KeyringStatus:
    """Probe host ``secret-tool`` / Secret Service availability without unlocking or decrypting (#236)."""
    tool = shutil.which("secret-tool")
    if not tool:
        return KeyringStatus(
            available=False,
            ready=False,
            locked=False,
            tool_path=None,
            reason="secret-tool (libsecret) is not installed on host",
        )
    if not _has_session_bus():
        return KeyringStatus(
            available=False,
            ready=False,
            locked=False,
            tool_path=tool,
            reason="No D-Bus session bus available for Secret Service keyring",
        )
    available, locked, reason = _probe_secret_service_locked(timeout=timeout)
    return KeyringStatus(
        available=available,
        ready=available and not locked,
        locked=locked,
        tool_path=tool,
        reason=reason,
    )


def _require_secret_tool() -> str:
    tool = shutil.which("secret-tool")
    if not tool:
        raise CompartmentError(
            "secret-tool (libsecret) is not installed; cannot access encrypted keyring."
        )
    if not _has_session_bus():
        raise CompartmentError(
            "No D-Bus session bus available; cannot access encrypted Secret Service keyring."
        )
    return tool


def _ensure_keyring_unlocked(action: str) -> None:
    status = detect_keyring_status()
    if status.locked:
        raise CompartmentError(f"Host keyring is locked; cannot {action}.")
    if not status.available:
        raise CompartmentError(f"Host Secret Service keyring unavailable; cannot {action}: {status.reason}")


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
        raise CompartmentError(
            f"Failed to remove secret '{key}' from keyring: {detail or f'exit {res.returncode}'}"
        )


def purge_compartment_keyring_secrets(
    media_id: str,
    keys: Sequence[str] = (),
    *,
    timeout: float = 10.0,
) -> None:
    """Remove all keyring secrets belonging to immutable compartment ``media_id`` (#236)."""
    tool = _require_secret_tool()
    _ensure_keyring_unlocked(f"purge secrets for '{media_id}'")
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
        if keys:
            for key in keys:
                _keyring_clear(media_id, key, timeout=timeout)
        else:
            raise CompartmentError(
                f"Failed to purge keyring secrets for '{media_id}': {detail or f'exit {res.returncode}'}"
            )


def validate_secret_key(key: str) -> str:
    """Validate an environment variable name for a compartment secret."""
    if not isinstance(key, str):
        raise CompartmentValidationError("Secret key must be a string")
    cleaned = key.strip()
    if not cleaned or not _SECRET_KEY_RE.match(cleaned):
        raise CompartmentValidationError(
            f"Invalid secret key {key!r}: must be a valid POSIX env var name "
            "(letters, digits, underscore; cannot start with a digit)."
        )
    if cleaned in _RESERVED_SECRET_KEYS:
        raise CompartmentValidationError(
            f"Secret key {cleaned!r} is reserved and cannot be overridden via secrets."
        )
    return cleaned


def get_secrets_path(compartment_name: str, *, base_dir: Path | None = None) -> Path:
    """Return the host path to ``<compartment>/secrets.env``."""
    return get_compartment_dir(compartment_name, base_dir) / SECRETS_FILENAME


def _parse_secrets_env(text: str) -> dict[str, str]:
    """Parse a POSIX-quoted ``KEY='value'`` secrets file."""
    secrets: dict[str, str] = {}
    try:
        tokens = shlex.split(text, comments=True)
    except ValueError as e:
        raise CompartmentValidationError(f"Corrupted secrets file: {e}") from e

    for token in tokens:
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        if _SECRET_KEY_RE.match(key):
            secrets[key] = value
    return secrets


def _serialize_secrets_env(secrets: dict[str, str]) -> str:
    """Render secrets as POSIX ``sh``-sourceable single-quoted assignments."""
    lines = ["# bui compartment secrets — sourced inside sandbox at launch"]
    for key in sorted(secrets):
        lines.append(f"{key}={shlex.quote(secrets[key])}")
    return "\n".join(lines) + "\n"


def _load_plaintext_secrets(compartment_name: str, *, base_dir: Path | None = None) -> dict[str, str]:
    path = get_secrets_path(compartment_name, base_dir=base_dir)
    if not path.exists():
        return {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise CompartmentValidationError(f"Failed to read {path}: {e}") from e
    return _parse_secrets_env(text)


def _save_plaintext_secrets(compartment_name: str, secrets: dict[str, str], *, base_dir: Path | None = None) -> None:
    path = get_secrets_path(compartment_name, base_dir=base_dir)
    if secrets:
        _write_secrets_atomic(path, _serialize_secrets_env(secrets))
    else:
        path.unlink(missing_ok=True)


def _load_keyring_secrets(comp: Compartment, keys: Sequence[str] | None = None) -> dict[str, str]:
    target_keys = list(dict.fromkeys(keys)) if keys is not None else list(comp.secret_keys)
    if not target_keys:
        return {}
    known = set(comp.secret_keys)
    missing = [k for k in target_keys if k not in known]
    if missing:
        raise CompartmentValidationError(
            f"Secret(s) not found in compartment '{comp.name}': {', '.join(missing)}"
        )
    secrets: dict[str, str] = {}
    for key in target_keys:
        val = _keyring_lookup(comp.media_id, key)
        if val is None:
            raise CompartmentError(
                f"Secret '{key}' is listed for compartment '{comp.name}' but missing from keyring."
            )
        secrets[key] = val
    return secrets


def load_compartment_secrets(
    compartment_name: str,
    *,
    base_dir: Path | None = None,
    keys: Sequence[str] | None = None,
) -> dict[str, str]:
    """Load secrets for ``compartment_name`` from its configured backend under shared lock (#230)."""
    try:
        with compartment_lock_if_unheld(compartment_name, base_dir=base_dir, shared=True):
            comp = load_compartment(compartment_name, base_dir=base_dir)
            if comp.secrets_backend == "keyring":
                return _load_keyring_secrets(comp, keys=keys)
            stored = _load_plaintext_secrets(compartment_name, base_dir=base_dir)
            if keys is None:
                return stored
            missing = [k for k in keys if k not in stored]
            if missing:
                raise CompartmentValidationError(
                    f"Secret(s) not found in compartment '{compartment_name}': {', '.join(missing)}"
                )
            return {k: stored[k] for k in keys}
    except CompartmentNotFoundError:
        return {}


def list_compartment_secret_keys(
    compartment_name: str,
    *,
    base_dir: Path | None = None,
) -> list[str]:
    """Return sorted secret key names for ``compartment_name`` without unlocking keyring (#230)."""
    try:
        with compartment_lock_if_unheld(compartment_name, base_dir=base_dir, shared=True):
            comp = load_compartment(compartment_name, base_dir=base_dir)
            if comp.secrets_backend == "keyring":
                return sorted(set(comp.secret_keys))
            return sorted(_load_plaintext_secrets(compartment_name, base_dir=base_dir))
    except CompartmentNotFoundError:
        return []


def has_leftover_plaintext_secrets(
    compartment_name: str,
    *,
    base_dir: Path | None = None,
) -> bool:
    """Return True if ``compartment_name`` uses keyring backend yet a plaintext ``secrets.env`` remains."""
    try:
        with compartment_lock_if_unheld(compartment_name, base_dir=base_dir, shared=True):
            comp = load_compartment(compartment_name, base_dir=base_dir)
            return comp.secrets_backend == "keyring" and get_secrets_path(
                compartment_name, base_dir=base_dir
            ).exists()
    except CompartmentNotFoundError:
        return False


def _write_secrets_atomic(path: Path, content: str) -> None:
    """Atomically write ``secrets.env`` with mode ``0600`` (never truncates in place)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        write_file_atomic(tmp_path, content, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _check_expected_media_id(comp: Compartment, expected_media_id: str | None) -> None:
    if expected_media_id is not None and comp.media_id != expected_media_id:
        raise CompartmentError(
            f"Compartment '{comp.name}' was recreated or replaced; reload before editing secrets."
        )


def _persist_compartment_meta(comp: Compartment, *, base_dir: Path | None = None) -> None:
    atomic_write_json(comp.get_metadata_path(base_dir), comp.to_dict(), mode=0o600)


def update_compartment_secrets(
    compartment_name: str,
    mutator: Callable[[dict[str, str]], None],
    *,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
) -> dict[str, str]:
    """Atomically load, mutate, and commit secrets under the compartment lock (#230, #236)."""
    with compartment_lock_if_unheld(compartment_name, base_dir=base_dir):
        comp = load_compartment(compartment_name, base_dir=base_dir)
        _check_expected_media_id(comp, expected_media_id)

        if comp.secrets_backend == "keyring":
            before = _load_keyring_secrets(comp)
            secrets = dict(before)
            mutator(secrets)
            for k, v in list(secrets.items()):
                validate_secret_key(k)
                if "\x00" in v:
                    raise CompartmentValidationError("Secret value cannot contain NUL bytes")

            written: list[str] = []
            try:
                for k, v in secrets.items():
                    if before.get(k) != v:
                        _keyring_store(comp.media_id, comp.name, k, v)
                        written.append(k)
                        readback = _keyring_lookup(comp.media_id, k)
                        if readback != v:
                            raise CompartmentError(
                                f"Keyring readback mismatch while saving secret '{k}'."
                            )
            except BaseException:
                # Best-effort rollback for newly added keys
                for k in written:
                    try:
                        if k in before:
                            _keyring_store(comp.media_id, comp.name, k, before[k])
                        else:
                            _keyring_clear(comp.media_id, k)
                    except CompartmentError:
                        pass
                raise

            # Commit updated secret_keys metadata BEFORE clearing removed keys from keyring
            # so a crash between metadata commit and clear cannot permanently brick future reads (#230, #236).
            removed_keys = [k for k in before if k not in secrets]
            if removed_keys:
                _ensure_keyring_unlocked("remove compartment secret(s)")
            comp.secret_keys = sorted(secrets)
            _persist_compartment_meta(comp, base_dir=base_dir)
            for k in removed_keys:
                _keyring_clear(comp.media_id, k)
            return dict(secrets)

        secrets = _load_plaintext_secrets(compartment_name, base_dir=base_dir)
        mutator(secrets)
        for k, v in list(secrets.items()):
            validate_secret_key(k)
            if "\x00" in v:
                raise CompartmentValidationError("Secret value cannot contain NUL bytes")
        _save_plaintext_secrets(compartment_name, secrets, base_dir=base_dir)
        return dict(secrets)


def set_compartment_secret(
    compartment_name: str,
    key: str,
    value: str,
    *,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
) -> Path | str:
    """Create or update a secret for an existing compartment."""
    valid_key = validate_secret_key(key)
    if "\x00" in value:
        raise CompartmentValidationError("Secret value cannot contain NUL bytes")

    def _mutate(secrets: dict[str, str]) -> None:
        secrets[valid_key] = value

    with compartment_lock_if_unheld(compartment_name, base_dir=base_dir):
        update_compartment_secrets(
            compartment_name,
            _mutate,
            base_dir=base_dir,
            expected_media_id=expected_media_id,
        )
        comp = load_compartment(compartment_name, base_dir=base_dir)
        if comp.secrets_backend == "keyring":
            return f"keyring:{comp.media_id}/{valid_key}"
        return get_secrets_path(compartment_name, base_dir=base_dir)


def remove_compartment_secret(
    compartment_name: str,
    key: str,
    *,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
) -> bool:
    """Remove ``key`` from a compartment's secrets. Returns True if it existed."""
    valid_key = validate_secret_key(key)
    removed = False

    def _mutate(secrets: dict[str, str]) -> None:
        nonlocal removed
        if valid_key in secrets:
            del secrets[valid_key]
            removed = True

    update_compartment_secrets(
        compartment_name,
        _mutate,
        base_dir=base_dir,
        expected_media_id=expected_media_id,
    )
    return removed


def migrate_compartment_secrets(
    compartment_name: str,
    target_backend: str,
    *,
    base_dir: Path | None = None,
    expected_media_id: str | None = None,
) -> list[str]:
    """Migrate a compartment's secrets between ``plaintext`` and ``keyring`` with readback (#236)."""
    if target_backend not in VALID_SECRETS_BACKENDS:
        raise CompartmentValidationError(
            f"Invalid target secrets backend {target_backend!r}: must be 'plaintext' or 'keyring'"
        )

    with compartment_lock_if_unheld(compartment_name, base_dir=base_dir):
        comp = load_compartment(compartment_name, base_dir=base_dir)
        _check_expected_media_id(comp, expected_media_id)
        source_backend = comp.secrets_backend
        if source_backend == target_backend:
            # Recover from an interrupted plaintext -> keyring migration where metadata
            # committed before secrets.env was unlinked (#236).
            if target_backend == "keyring":
                plain_path = get_secrets_path(compartment_name, base_dir=base_dir)
                if plain_path.exists():
                    status = detect_keyring_status()
                    if not status.ready:
                        raise CompartmentError(
                            f"Cannot finish cleanup of leftover secrets.env: {status.reason}"
                        )
                    _load_keyring_secrets(comp)
                    plain_path.unlink(missing_ok=True)
            return list_compartment_secret_keys(compartment_name, base_dir=base_dir)

        if source_backend == "keyring":
            secrets = _load_keyring_secrets(comp)
        else:
            secrets = _load_plaintext_secrets(compartment_name, base_dir=base_dir)

        if target_backend == "keyring":
            # Always verify keyring readiness, even for an empty compartment (#236).
            status = detect_keyring_status()
            if not status.ready:
                raise CompartmentError(
                    f"Cannot migrate secrets to keyring: {status.reason}"
                )
            stored_keys: list[str] = []
            try:
                for k in sorted(secrets):
                    _keyring_store(comp.media_id, comp.name, k, secrets[k])
                    stored_keys.append(k)
                    if _keyring_lookup(comp.media_id, k) != secrets[k]:
                        raise CompartmentError(
                            f"Keyring readback verification failed for secret '{k}'; migration aborted."
                        )
            except BaseException:
                for k in stored_keys:
                    try:
                        _keyring_clear(comp.media_id, k)
                    except CompartmentError:
                        pass
                raise

            comp.secrets_backend = "keyring"
            comp.secret_keys = sorted(secrets)
            _persist_compartment_meta(comp, base_dir=base_dir)
            # Only remove plaintext store after keyring readback AND metadata commit succeed.
            get_secrets_path(compartment_name, base_dir=base_dir).unlink(missing_ok=True)
            return list(comp.secret_keys)

        # target_backend == "plaintext"
        plain_path = get_secrets_path(compartment_name, base_dir=base_dir)
        had_existing_plain = plain_path.exists()
        prev_plain = plain_path.read_text(encoding="utf-8") if had_existing_plain else None
        try:
            _save_plaintext_secrets(compartment_name, secrets, base_dir=base_dir)
            readback = _load_plaintext_secrets(compartment_name, base_dir=base_dir)
            if readback != secrets:
                raise CompartmentError(
                    "Plaintext readback verification failed; migration aborted."
                )
        except BaseException:
            if had_existing_plain and prev_plain is not None:
                _write_secrets_atomic(plain_path, prev_plain)
            else:
                plain_path.unlink(missing_ok=True)
            raise

        old_keys = list(comp.secret_keys)
        old_media_id = comp.media_id
        comp.secrets_backend = "plaintext"
        comp.secret_keys = []
        _persist_compartment_meta(comp, base_dir=base_dir)
        if old_keys:
            purge_compartment_keyring_secrets(old_media_id, old_keys)
        return sorted(secrets)


def is_scoped_secrets_path(path: str | Path) -> bool:
    """Return True if ``path`` refers to a temporary ``bui-scoped-secrets-*`` copy."""
    return Path(path).name.startswith("bui-scoped-secrets-")


def cleanup_scoped_secrets_file(path: str | Path | None) -> None:
    """Unlink a temporary scoped secrets file if present; never touch primary ``secrets.env``."""
    if not path or not is_scoped_secrets_path(path):
        return
    try:
        Path(path).unlink(missing_ok=True)
    except OSError:
        pass


def prepare_launch_secrets_payload(
    compartment_name: str,
    *,
    keys: Sequence[str] | None = None,
    base_dir: Path | None = None,
) -> tuple[str | None, list[str]]:
    """Build an in-memory POSIX-quoted secrets payload for zero-disk launch delivery (#236)."""
    with compartment_lock_if_unheld(compartment_name, base_dir=base_dir, shared=True):
        comp = load_compartment(compartment_name, base_dir=base_dir)
        if keys is not None:
            requested: list[str] = []
            seen: set[str] = set()
            for raw_key in keys:
                valid_key = validate_secret_key(raw_key)
                if valid_key not in seen:
                    seen.add(valid_key)
                    requested.append(valid_key)
            if not requested:
                return None, []
            subset = (
                _load_keyring_secrets(comp, keys=requested)
                if comp.secrets_backend == "keyring"
                else load_compartment_secrets(compartment_name, base_dir=base_dir, keys=requested)
            )
            return _serialize_secrets_env(subset), sorted(subset)

        # All stored keys requested (skip keyring entirely if empty)
        if comp.secrets_backend == "keyring":
            if not comp.secret_keys:
                return None, []
            stored = _load_keyring_secrets(comp)
        else:
            stored = _load_plaintext_secrets(compartment_name, base_dir=base_dir)
        if not stored:
            return None, []
        return _serialize_secrets_env(stored), sorted(stored)


def create_secrets_memfd(payload: str) -> int:
    """Write ``payload`` into a sealed anonymous in-memory descriptor (no disk file, #236)."""
    raw = payload.encode("utf-8")
    if hasattr(os, "memfd_create"):
        mfd_flags = getattr(os, "MFD_CLOEXEC", 0) | getattr(os, "MFD_ALLOW_SEALING", 0)
        fd = os.memfd_create("bui-secrets", mfd_flags)
        try:
            view = memoryview(raw)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.lseek(fd, 0, os.SEEK_SET)
            f_add_seals = getattr(fcntl, "F_ADD_SEALS", None)
            if f_add_seals is not None:
                seals = (
                    getattr(fcntl, "F_SEAL_WRITE", 0)
                    | getattr(fcntl, "F_SEAL_SHRINK", 0)
                    | getattr(fcntl, "F_SEAL_GROW", 0)
                    | getattr(fcntl, "F_SEAL_SEAL", 0)
                )
                if seals:
                    try:
                        fcntl.fcntl(fd, f_add_seals, seals)
                    except OSError:
                        pass
            os.set_inheritable(fd, True)
            return fd
        except BaseException:
            os.close(fd)
            raise
    rfd, wfd = os.pipe()
    try:
        os.set_inheritable(rfd, True)
        # Feed payloads asynchronously when > 32 KiB so os.write() cannot deadlock
        # against the Linux pipe buffer capacity (typically 64 KiB).
        if len(raw) > 32768:
            def _feed_pipe(write_fd: int, data: bytes) -> None:
                try:
                    view = memoryview(data)
                    written = 0
                    while written < len(view):
                        written += os.write(write_fd, view[written:])
                except OSError:
                    pass
                finally:
                    try:
                        os.close(write_fd)
                    except OSError:
                        pass

            t = threading.Thread(target=_feed_pipe, args=(wfd, raw), daemon=True)
            t.start()
            wfd = -1
            return rfd

        view = memoryview(raw)
        written = 0
        while written < len(view):
            written += os.write(wfd, view[written:])
        os.close(wfd)
        wfd = -1
        return rfd
    except BaseException:
        if wfd != -1:
            os.close(wfd)
        os.close(rfd)
        raise


def write_scoped_secrets_file(
    compartment_name: str,
    keys: Sequence[str],
    *,
    base_dir: Path | None = None,
) -> tuple[Path, list[str]]:
    """Legacy helper: write a private ``0600`` temporary secrets file containing only ``keys``."""
    payload, sorted_keys = prepare_launch_secrets_payload(
        compartment_name,
        keys=keys,
        base_dir=base_dir,
    )
    if payload is None:
        raise CompartmentValidationError("No secret keys specified")
    comp_dir = get_compartment_dir(compartment_name, base_dir)
    comp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = comp_dir / f"bui-scoped-secrets-{os.getpid()}-{uuid.uuid4().hex[:12]}.env"
    try:
        write_file_atomic(tmp_path, payload, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return tmp_path, sorted_keys
