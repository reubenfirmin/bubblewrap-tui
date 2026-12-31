"""Plaintext ``secrets.env`` key validation and atomic POSIX I/O backend (#236, #282)."""

from __future__ import annotations

import os
import re
import shlex
import uuid
from pathlib import Path

from bui.core.compartments.model import CompartmentValidationError, get_compartment_dir
from bui.core.fileutils import ensure_private_dir, write_file_atomic

SECRETS_FILENAME = "secrets.env"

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
            if key in _RESERVED_SECRET_KEYS:
                raise CompartmentValidationError(
                    f"Reserved environment variable {key!r} is not allowed in secrets file."
                )
            secrets[key] = value
    return secrets


def _serialize_secrets_env(secrets: dict[str, str]) -> str:
    """Render secrets as POSIX ``sh``-sourceable single-quoted assignments."""
    lines = ["# bui compartment secrets — sourced inside sandbox at launch"]
    for key in sorted(secrets):
        lines.append(f"{key}={shlex.quote(secrets[key])}")
    return "\n".join(lines) + "\n"


def _write_secrets_atomic(path: Path, content: str) -> None:
    """Atomically write ``secrets.env`` with mode ``0600`` (never truncates in place)."""
    ensure_private_dir(path.parent)
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        write_file_atomic(tmp_path, content, 0o600)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _load_plaintext_secrets(compartment_name: str, *, base_dir: Path | None = None) -> dict[str, str]:
    path = get_secrets_path(compartment_name, base_dir=base_dir)
    if not path.exists():
        return {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise CompartmentValidationError(f"Failed to read {path}: {e}") from e
    return _parse_secrets_env(text)


def _save_plaintext_secrets(
    compartment_name: str,
    secrets: dict[str, str],
    *,
    base_dir: Path | None = None,
) -> None:
    path = get_secrets_path(compartment_name, base_dir=base_dir)
    if secrets:
        _write_secrets_atomic(path, _serialize_secrets_env(secrets))
    else:
        path.unlink(missing_ok=True)
