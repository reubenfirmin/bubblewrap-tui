"""Zero-disk launch delivery (``memfd``/pipe) and scoped temp-file helpers for secrets (#236, #282)."""

from __future__ import annotations

import fcntl
import os
import threading
import uuid
from collections.abc import Sequence
from pathlib import Path

from bui.core.compartments.model import CompartmentValidationError, get_compartment_dir
from bui.core.compartments.secrets.dbus_probe import _facade_attr
from bui.core.compartments.secrets.journal import load_compartment_secrets
from bui.core.compartments.secrets.keyring_backend import _load_keyring_secrets
from bui.core.compartments.secrets.plaintext_backend import (
    _load_plaintext_secrets,
    _serialize_secrets_env,
    validate_secret_key,
)
from bui.core.compartments.storage import compartment_lock_if_unheld, load_compartment
from bui.core.fileutils import write_file_atomic

SANDBOX_SECRETS_PATH = "/run/bui-secrets.env"
SANDBOX_SECRETS_MEMFD_SENTINEL = "__BUI_SECRETS_MEMFD__"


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
    write_fn = _facade_attr("write_file_atomic", write_file_atomic)
    try:
        write_fn(tmp_path, payload, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return tmp_path, sorted_keys
