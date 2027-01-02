"""Plaintext ``secrets.env`` key validation and atomic POSIX I/O backend (#236, #282, #384)."""

from __future__ import annotations

import errno
import os
import shlex
import stat
import uuid
from pathlib import Path

from bui.core.compartments.model import (
    CompartmentValidationError,
    _RESERVED_SECRET_KEYS,
    _SECRET_KEY_RE,
    get_compartment_dir,
    validate_secret_key,
)
from bui.core.fileutils import ensure_private_dir, write_file_atomic

SECRETS_FILENAME = "secrets.env"
MAX_SECRETS_FILE_BYTES = 1024 * 1024  # 1 MiB safety cap


def get_secrets_path(compartment_name: str, *, base_dir: Path | None = None) -> Path:
    """Return the host path to ``<compartment>/secrets.env``."""
    return get_compartment_dir(compartment_name, base_dir) / SECRETS_FILENAME


def _parse_secrets_env(text: str) -> dict[str, str]:
    """Parse a POSIX-quoted ``KEY='value'`` secrets file."""
    if "\x00" in text:
        raise CompartmentValidationError("Secrets file cannot contain NUL bytes.")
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
    """Render secrets as POSIX ``sh``-sourceable single-quoted assignments (#384)."""
    lines = ["# bui compartment secrets — sourced inside sandbox at launch"]
    for key in sorted(secrets):
        valid_key = validate_secret_key(key)
        val = secrets[key]
        if not isinstance(val, str):
            raise CompartmentValidationError(f"Secret value for {valid_key!r} must be a string")
        if "\x00" in val:
            raise CompartmentValidationError(
                f"Secret value for {valid_key!r} cannot contain NUL bytes"
            )
        lines.append(f"{valid_key}={shlex.quote(val)}")
    return "\n".join(lines) + "\n"


def _write_secrets_atomic(path: Path, content: str) -> None:
    """Atomically write ``secrets.env`` with mode ``0600`` (never truncates in place)."""
    try:
        ensure_private_dir(path.parent)
    except PermissionError as e:
        raise CompartmentValidationError(f"Untrusted secrets directory {path.parent}: {e}") from e
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        write_file_atomic(tmp_path, content, 0o600)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _load_plaintext_secrets(compartment_name: str, *, base_dir: Path | None = None) -> dict[str, str]:
    """Safely open and parse ``secrets.env`` via ``O_NOFOLLOW | O_NONBLOCK`` (#384).

    Refuses symlinks, non-regular files (FIFOs/sockets/devices), files not owned
    by ``os.getuid()``, files with group/world permissions (``mode & 0o077 != 0``),
    oversized files, and NUL bytes.
    """
    path = get_secrets_path(compartment_name, base_dir=base_dir)
    if not os.path.lexists(path):
        return {}

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        return {}
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise CompartmentValidationError(f"Refusing symlinked secrets file: {path}") from e
        raise CompartmentValidationError(f"Failed to open {path}: {e}") from e

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CompartmentValidationError(f"Refusing non-regular secrets file: {path}")
        if st.st_uid != os.getuid():
            raise CompartmentValidationError(
                f"Refusing secrets file not owned by uid {os.getuid()}: {path}"
            )
        if (st.st_mode & 0o077) != 0:
            raise CompartmentValidationError(
                f"Refusing secrets file {path} with insecure permissions "
                f"{oct(stat.S_IMODE(st.st_mode))} (expected 0o600); run `chmod 600` to repair."
            )
        chunks: list[bytes] = []
        total = 0
        limit = MAX_SECRETS_FILE_BYTES + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_SECRETS_FILE_BYTES:
            raise CompartmentValidationError(
                f"Secrets file exceeds maximum allowed size ({MAX_SECRETS_FILE_BYTES} bytes): {path}"
            )
        raw = b"".join(chunks)
    except OSError as e:
        raise CompartmentValidationError(f"Failed to read {path}: {e}") from e
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if b"\x00" in raw:
        raise CompartmentValidationError(f"Refusing secrets file containing NUL bytes: {path}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise CompartmentValidationError(f"Secrets file is not valid UTF-8 ({path}): {e}") from e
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
