"""Per-compartment secrets storage (``secrets.env``, mode ``0600``).

Secrets are stored separately from ``compartment.json`` inside each
compartment's private ``0700`` directory and injected into the sandbox via a
read-only mount at ``/run/bui-secrets.env`` sourced immediately before
``exec "$@"``. Secret values therefore never appear in ``bwrap`` argv,
``/proc/<pid>/cmdline``, ``/tmp``, shell history, or the startup banner.
"""

from __future__ import annotations

import os
import re
import shlex
import uuid
from pathlib import Path
from typing import Sequence

from bui.core.compartments.model import (
    CompartmentValidationError,
    get_compartment_dir,
)
from bui.core.compartments.storage import load_compartment
from bui.core.fileutils import write_file_atomic

SECRETS_FILENAME = "secrets.env"
SANDBOX_SECRETS_PATH = "/run/bui-secrets.env"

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
    lines = ["# bui compartment secrets (0600) — sourced inside sandbox at launch"]
    for key in sorted(secrets):
        lines.append(f"{key}={shlex.quote(secrets[key])}")
    return "\n".join(lines) + "\n"


def load_compartment_secrets(
    compartment_name: str,
    *,
    base_dir: Path | None = None,
) -> dict[str, str]:
    """Load all secrets for ``compartment_name`` (empty dict if none stored)."""
    path = get_secrets_path(compartment_name, base_dir=base_dir)
    if not path.exists():
        return {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise CompartmentValidationError(f"Failed to read {path}: {e}") from e
    return _parse_secrets_env(text)


def list_compartment_secret_keys(
    compartment_name: str,
    *,
    base_dir: Path | None = None,
) -> list[str]:
    """Return sorted secret key names for ``compartment_name`` (never values)."""
    return sorted(load_compartment_secrets(compartment_name, base_dir=base_dir))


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


def set_compartment_secret(
    compartment_name: str,
    key: str,
    value: str,
    *,
    base_dir: Path | None = None,
) -> Path:
    """Create or update a secret for an existing compartment (written ``0600``)."""
    # Verify the compartment exists first.
    load_compartment(compartment_name, base_dir=base_dir)
    valid_key = validate_secret_key(key)
    if "\x00" in value:
        raise CompartmentValidationError("Secret value cannot contain NUL bytes")

    secrets = load_compartment_secrets(compartment_name, base_dir=base_dir)
    secrets[valid_key] = value
    path = get_secrets_path(compartment_name, base_dir=base_dir)
    _write_secrets_atomic(path, _serialize_secrets_env(secrets))
    return path


def remove_compartment_secret(
    compartment_name: str,
    key: str,
    *,
    base_dir: Path | None = None,
) -> bool:
    """Remove ``key`` from a compartment's secrets. Returns True if it existed."""
    load_compartment(compartment_name, base_dir=base_dir)
    valid_key = validate_secret_key(key)

    secrets = load_compartment_secrets(compartment_name, base_dir=base_dir)
    if valid_key not in secrets:
        return False

    del secrets[valid_key]
    path = get_secrets_path(compartment_name, base_dir=base_dir)
    if secrets:
        _write_secrets_atomic(path, _serialize_secrets_env(secrets))
    else:
        path.unlink(missing_ok=True)
    return True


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


def write_scoped_secrets_file(
    compartment_name: str,
    keys: Sequence[str],
    *,
    base_dir: Path | None = None,
) -> tuple[Path, list[str]]:
    """Write a private ``0600`` temporary secrets file containing only ``keys``.

    Stored inside the compartment's private ``0700`` directory using the
    ``bui-scoped-secrets-*`` filename prefix so ``execute_sandbox`` unlinks it
    automatically after foreground or detached completion (#208).
    """
    load_compartment(compartment_name, base_dir=base_dir)
    stored = load_compartment_secrets(compartment_name, base_dir=base_dir)

    requested: list[str] = []
    seen: set[str] = set()
    for raw_key in keys:
        valid_key = validate_secret_key(raw_key)
        if valid_key not in seen:
            seen.add(valid_key)
            requested.append(valid_key)

    missing = [k for k in requested if k not in stored]
    if missing:
        raise CompartmentValidationError(
            f"Secret(s) not found in compartment '{compartment_name}': {', '.join(missing)}"
        )

    subset = {k: stored[k] for k in requested}
    comp_dir = get_compartment_dir(compartment_name, base_dir)
    comp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = comp_dir / f"bui-scoped-secrets-{os.getpid()}-{uuid.uuid4().hex[:12]}.env"
    try:
        write_file_atomic(tmp_path, _serialize_secrets_env(subset), 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return tmp_path, sorted(subset)
