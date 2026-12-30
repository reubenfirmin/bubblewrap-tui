"""File utilities for secure file operations."""

from __future__ import annotations

import json
import os
import re
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bui.core.primitives.fs_tree import (
    MAX_OPEN_TREE_FDS as _MAX_OPEN_TREE_FDS,
    chmod_nofollow,
    reopen_dir_chain as _reopen_dir_chain,
    safe_rmtree,
    safe_rmtree_fd as _safe_rmtree_fd,
)


_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:"
    r"\[[0-?]*[ -/]*[@-~]"  # CSI sequences
    r"|\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC sequences (BEL or ST terminated)
    r"|[PX^_].*?(?:\x1b\\|$)"  # DCS/SOS/PM/APC sequences
    r"|[@-Z\\-_]"  # 2-byte Fe/Fp/Fs sequences
    r")",
    re.DOTALL,
)
_CTRL_KEEP_NL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_CTRL_ALL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")


def sanitize_terminal_text(text: str, *, preserve_newlines: bool = False) -> str:
    """Strip ANSI/OSC/CSI escape sequences and C0/C1 control characters from untrusted text.

    Prevents sandboxed processes from injecting terminal escape sequences (such as
    OSC 52 clipboard writes, title changes, or CSI screen manipulation) when host
    CLI/TUI commands display process cmdlines, DNS queries, audit hostnames, or logs.
    """
    if not text:
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    if preserve_newlines:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
        return _CTRL_KEEP_NL_RE.sub("", cleaned)
    return _CTRL_ALL_RE.sub(" ", cleaned)


def dir_usage(path: Path) -> tuple[int, int]:
    """Return ``(total_bytes, file_count)`` for a directory without following symlinks.

    Uses an iterative ``os.scandir()`` traversal so deep directory trees cannot
    hit Python's recursion limit and symlink loops are never traversed.
    """
    if not path.exists():
        return 0, 0
    total_bytes = 0
    file_count = 0
    stack: list[str] = [os.fspath(path)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            if not entry.is_dir(follow_symlinks=True):
                                file_count += 1
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            st = entry.stat(follow_symlinks=False)
                            file_count += 1
                            total_bytes += st.st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total_bytes, file_count


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format (second precision)."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def ensure_private_dir(path: Path) -> Path:
    """Create or verify a user-owned, non-symlink directory with mode ``0o700``.

    Raises:
        PermissionError: If ``path`` is a symlink, not a directory, or owned by
            another user.
    """
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"Refusing to use non-directory/symlink runtime path: {path}")
    if st.st_uid != os.getuid():
        raise PermissionError(f"Refusing to use runtime directory owned by another user: {path}")
    if stat.S_IMODE(st.st_mode) & 0o077:
        fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchmod(fd, 0o700)
        finally:
            os.close(fd)
    return path


def get_private_runtime_fallback_dir(subdir: str) -> Path:
    """Return a private ``0o700`` fallback runtime dir under ``$XDG_STATE_HOME/bui/runtime``.

    Avoids predictable shared ``/tmp/bui-*-<uid>`` directories that another local
    user could pre-create on multi-user hosts.
    """
    from bui.core.paths import get_state_dir

    bui_state = ensure_private_dir(get_state_dir())
    rt_root = ensure_private_dir(bui_state / "runtime")
    return ensure_private_dir(rt_root / subdir)


def write_file_atomic(path: Path, content: str, mode: int) -> None:
    """Write file with permissions set atomically to prevent TOCTOU races.

    Uses os.open() with O_CREAT | O_EXCL to atomically create the file
    with the correct permissions, avoiding a race window between write and chmod.

    Args:
        path: Path to write to
        content: File content
        mode: File permission mode (e.g., 0o755, 0o444)

    Raises:
        FileExistsError: If the file already exists
        OSError: If file creation fails
    """
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        data = content.encode("utf-8")
        view = memoryview(data)
        total = 0
        while total < len(data):
            written = os.write(fd, view[total:])
            if written <= 0:
                raise OSError("Short write: os.write returned 0 bytes")
            total += written
    finally:
        os.close(fd)


def write_text_atomic_replace(
    path: Path,
    content: str,
    mode: int = 0o600,
    *,
    private_dir: bool = True,
) -> None:
    """Atomically write/replace ``path`` with ``content`` at ``mode`` via temp file + ``os.replace``.

    Enforces a ``0o700`` non-symlink parent directory when ``private_dir=True``
    (default, for profiles/state). Pass ``private_dir=False`` for shared desktop
    entry/icon directories that must keep ``0o755`` permissions. Removes the temp
    file on any ``BaseException`` (including ``KeyboardInterrupt``) so interrupted
    writes always leave the prior file intact (#218, #222, #224).
    """
    if private_dir:
        ensure_private_dir(path.parent)
    else:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    tmp_path = path.parent / f".{path.name}.{uuid.uuid4().hex[:8]}.tmp"
    try:
        write_file_atomic(tmp_path, content, mode)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_json(path: Path, data: dict[str, Any], mode: int = 0o600) -> None:
    """Atomically write JSON with secure permissions via temp file + ``os.replace``."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = path.parent / f".{path.name}.{uuid.uuid4().hex[:8]}.tmp"
    content = json.dumps(data, indent=2) + "\n"
    try:
        write_file_atomic(tmp_path, content, mode)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
