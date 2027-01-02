"""Single canonical host-owned implementation of bounded launch logs and helper cleanup manifest (#274).

Pure Python stdlib at top level so both host modules (``process_runner``,
``cli/runtime``, ``detach_launcher``) and the standalone ``python3 -I``
``detach_holder.py`` daemon can load this exact implementation without any
host-to-daemon dependency or duplicated log-rotation logic.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import secrets
import stat
from collections.abc import Iterator, Sequence
from pathlib import Path

DEFAULT_MAX_LOG_BYTES = 1024 * 1024  # 1 MiB continuous cap for detached launch.log (#204)
MAX_LAUNCH_LOG_BYTES = DEFAULT_MAX_LOG_BYTES

# Shared manifest of transient helper filenames created inside bui-audit-*/bui-net-* dirs (#232, #274, #344).
# Retains legacy wrapper.sh / audit-wrapper.sh entries for safe cleanup of older artifacts.
TRANSIENT_HELPER_FILENAMES = frozenset({
    "launch.json",
    "audit-wrapper.sh",
    "wrapper.sh",
    "resolv.conf",
    "dns_config.json",
    "dns_config.json.ready",
    "dns_rules.json",
    "dns_proxy.pid",
    "dns_log.jsonl",
    "net_state.json",
    "secrets.sock",
})


def open_verified_log_dir_fd(log_path: Path, *, create: bool = False) -> int:
    """Open ``log_path.parent`` with ``O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`` (#233)."""
    parent = log_path.parent
    if create:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    return os.open(str(parent), flags)


def open_safe_log_fd(
    log_path: Path,
    flags: int,
    *,
    create_dir: bool = False,
    mode: int = 0o600,
    dir_fd: int | None = None,
) -> int:
    """Open ``log_path`` anchored at a verified dir_fd, refusing symlinks & non-regular files (#233)."""
    if not log_path.name or log_path.name in (".", ".."):
        raise OSError(errno.EINVAL, f"Invalid log filename: {log_path}")
    own_dir_fd = dir_fd is None
    eff_dir_fd = open_verified_log_dir_fd(log_path, create=create_dir) if own_dir_fd else dir_fd
    assert eff_dir_fd is not None
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    try:
        # Open non-blocking so opening a FIFO to reject it via S_ISREG never stalls.
        fd = os.open(log_path.name, flags | o_nofollow | o_cloexec | o_nonblock, mode, dir_fd=eff_dir_fd)
    finally:
        if own_dir_fd:
            os.close(eff_dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"Refusing non-regular log file: {log_path}")
        if o_nonblock and not (flags & o_nonblock):
            cur = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, cur & ~o_nonblock)
        if flags & os.O_CREAT:
            try:
                os.fchmod(fd, mode)
            except OSError:
                pass
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextlib.contextmanager
def acquire_log_lock(
    log_path: Path,
    *,
    create_dir: bool = False,
    dir_fd: int | None = None,
) -> Iterator[int]:
    """Acquire ``LOCK_EX`` on the companion ``.<name>.lock`` file safely anchored at ``dir_fd`` (#233)."""
    lock_path = log_path.parent / f".{log_path.name}.lock"
    fd = open_safe_log_fd(
        lock_path,
        os.O_CREAT | os.O_RDWR,
        create_dir=create_dir,
        mode=0o600,
        dir_fd=dir_fd,
    )
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield fd
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        os.close(fd)


def clear_safe_log(log_path: Path) -> bool:
    """Truncate ``log_path`` to 0 bytes safely anchored at a single ``dir_fd`` under the writer lock (#233).

    Returns ``False`` if the log file does not exist (without creating a lock file),
    ``True`` if cleared. Raises ``OSError`` if ``log_path`` (or its parent/lock) is
    a symlink or non-regular file.
    """
    try:
        dir_fd = open_verified_log_dir_fd(log_path, create=False)
    except FileNotFoundError:
        return False

    try:
        try:
            st = os.stat(log_path.name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"Refusing non-regular or symlinked log file: {log_path}")

        with acquire_log_lock(log_path, create_dir=False, dir_fd=dir_fd):
            try:
                fd = open_safe_log_fd(
                    log_path,
                    os.O_WRONLY,
                    create_dir=False,
                    mode=0o600,
                    dir_fd=dir_fd,
                )
            except FileNotFoundError:
                return False
            try:
                os.ftruncate(fd, 0)
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
            finally:
                os.close(fd)
        return True
    finally:
        os.close(dir_fd)


class _BoundedLogRelay:
    """Continuously write detached child output to ``log_path`` capped at ``max_bytes`` (#204, #233).

    Anchors all open, stat, lock, and atomic rotation operations at a verified
    directory FD so parent symlink swaps cannot redirect log I/O.
    """

    def __init__(self, log_path: Path, max_bytes: int = DEFAULT_MAX_LOG_BYTES) -> None:
        self.log_path = log_path
        self.max_bytes = max(64, int(max_bytes))
        self._lock_path = self.log_path.parent / f".{self.log_path.name}.lock"
        self._dir_fd: int | None = None
        self._fd: int | None = None
        self._lock_fd: int | None = None
        self._ensure_dir_fd()
        self._open_append()

    def _ensure_dir_fd(self) -> int | None:
        if self._dir_fd is not None:
            return self._dir_fd
        try:
            self._dir_fd = open_verified_log_dir_fd(self.log_path, create=True)
            return self._dir_fd
        except OSError:
            return None

    def _acquire_lock(self) -> int | None:
        dir_fd = self._ensure_dir_fd()
        if dir_fd is None:
            return None
        try:
            if self._lock_fd is None:
                self._lock_fd = open_safe_log_fd(
                    self._lock_path,
                    os.O_CREAT | os.O_RDWR,
                    create_dir=False,
                    mode=0o600,
                    dir_fd=dir_fd,
                )
            fcntl.flock(self._lock_fd, fcntl.LOCK_EX)
            return self._lock_fd
        except OSError:
            return None

    def _release_lock(self, lock_fd: int | None) -> None:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass

    def _close_data_fd(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None

    def _open_append(self) -> None:
        dir_fd = self._ensure_dir_fd()
        if dir_fd is None:
            self._fd = None
            return
        try:
            self._fd = open_safe_log_fd(
                self.log_path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                create_dir=False,
                mode=0o600,
                dir_fd=dir_fd,
            )
        except OSError:
            self._fd = None

    def _ensure_current_fd(self) -> int | None:
        """Ensure ``self._fd`` points to the live ``self.log_path`` inode via ``dir_fd`` and return its size."""
        dir_fd = self._ensure_dir_fd()
        if dir_fd is None:
            self._close_data_fd()
            return None
        try:
            path_st = os.stat(self.log_path.name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            path_st = None
        except OSError:
            self._close_data_fd()
            return None
        if path_st is not None and not stat.S_ISREG(path_st.st_mode):
            self._close_data_fd()
            return None
        if self._fd is not None and path_st is not None:
            try:
                fd_st = os.fstat(self._fd)
                if (fd_st.st_dev, fd_st.st_ino) == (path_st.st_dev, path_st.st_ino):
                    return path_st.st_size
            except OSError:
                pass
            self._close_data_fd()
        elif self._fd is not None:
            self._close_data_fd()
        self._open_append()
        if self._fd is None:
            return None
        try:
            return os.fstat(self._fd).st_size
        except OSError:
            self._close_data_fd()
            return None

    def _read_tail_bytes(self, budget: int) -> tuple[bytes, bool]:
        """Read up to ``budget`` bytes from the end of ``self.log_path`` anchored at ``self._dir_fd``."""
        if budget <= 0:
            return b"", False
        dir_fd = self._ensure_dir_fd()
        if dir_fd is None:
            return b"", False
        try:
            rfd = open_safe_log_fd(self.log_path, os.O_RDONLY, create_dir=False, dir_fd=dir_fd)
            try:
                fsize = os.fstat(rfd).st_size
                start = max(0, fsize - budget)
                if start > 0:
                    os.lseek(rfd, start, os.SEEK_SET)
                chunks: list[bytes] = []
                rem = budget
                while rem > 0:
                    part = os.read(rfd, min(65536, rem))
                    if not part:
                        break
                    chunks.append(part)
                    rem -= len(part)
                return b"".join(chunks), start > 0
            finally:
                os.close(rfd)
        except OSError:
            return b"", False

    def _rotate_with_new(self, incoming: bytes) -> int | None:
        self._close_data_fd()
        dir_fd = self._ensure_dir_fd()
        if dir_fd is None:
            return None
        if not incoming:
            keep_target = max(1, self.max_bytes // 2)
            tail, started_midfile = self._read_tail_bytes(keep_target)
            if started_midfile:
                nl = tail.find(b"\n")
                kept = tail[nl + 1 :] if (nl != -1 and nl < len(tail) - 1) else tail
            else:
                kept = tail
            if len(kept) > self.max_bytes:
                kept = kept[-self.max_bytes :]
        elif len(incoming) > self.max_bytes:
            tail = incoming[-self.max_bytes :]
            nl = tail.find(b"\n")
            # Never discard the entire newest record when '\n' is the final byte (#204).
            kept = tail[nl + 1 :] if (nl != -1 and nl < len(tail) - 1) else tail
        else:
            # Always retain the entire newest record when it fits within max_bytes (#204).
            existing_budget = min(
                self.max_bytes - len(incoming),
                max(0, (self.max_bytes // 2) - len(incoming)),
            )
            existing_tail = b""
            if existing_budget > 0:
                raw_tail, started_midfile = self._read_tail_bytes(existing_budget)
                if started_midfile:
                    nl = raw_tail.find(b"\n")
                    existing_tail = raw_tail[nl + 1 :] if nl != -1 else b""
                else:
                    existing_tail = raw_tail
            kept = existing_tail + incoming

        written_size: int | None = None
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        o_cloexec = getattr(os, "O_CLOEXEC", 0)
        tmp_name = f".launch-log-{os.getpid()}-{secrets.token_hex(6)}"
        tmp_fd = -1
        try:
            tmp_fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow | o_cloexec,
                0o600,
                dir_fd=dir_fd,
            )
            os.fchmod(tmp_fd, 0o600)
            view = memoryview(kept)
            written = 0
            while written < len(view):
                written += os.write(tmp_fd, view[written:])
            os.close(tmp_fd)
            tmp_fd = -1
            os.replace(tmp_name, self.log_path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            written_size = len(kept)
        except OSError:
            if tmp_fd != -1:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        self._open_append()
        return written_size

    def write(self, data: bytes) -> int | None:
        lock_fd = self._acquire_lock()
        # Fail closed when flock cannot be acquired so concurrent writers never exceed max_bytes (#204).
        if lock_fd is None:
            return None
        try:
            live_size = self._ensure_current_fd()
            if live_size is None or self._fd is None:
                return None
            if not data:
                if live_size > self.max_bytes:
                    return self._rotate_with_new(b"")
                return live_size
            if live_size + len(data) > self.max_bytes:
                return self._rotate_with_new(data)
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    written += os.write(self._fd, view[written:])
                return live_size + written
            except OSError:
                self._close_data_fd()
                return None
        finally:
            self._release_lock(lock_fd)

    def close(self) -> None:
        self._close_data_fd()
        if self._lock_fd is not None:
            try:
                os.close(self._lock_fd)
            except OSError:
                pass
            self._lock_fd = None
        if self._dir_fd is not None:
            try:
                os.close(self._dir_fd)
            except OSError:
                pass
            self._dir_fd = None


BoundedLogRelay = _BoundedLogRelay


def append_bounded_log(
    log_path: Path,
    data: bytes | str,
    max_bytes: int = DEFAULT_MAX_LOG_BYTES,
) -> int | None:
    """Append ``data`` to ``log_path`` under the shared flock while enforcing ``max_bytes`` (#204).

    Also trims an already-oversized log when ``data`` is empty. Rejects symlinks
    and never reads the full file into memory. Returns the resulting visible file
    size on success, or ``None`` if the file cannot be opened/updated.
    """
    payload = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
    relay = _BoundedLogRelay(log_path, max_bytes=max_bytes)
    try:
        return relay.write(payload)
    finally:
        relay.close()


def open_bounded_log(
    log_path: Path,
    header: str | None = None,
    details: Sequence[str] | None = None,
    *,
    max_log_bytes: int | None = None,
) -> tuple[int, int] | None:
    """Open ``log_path`` (mode 0600) for appending, enforcing ``max_log_bytes`` after write (#204, #274).

    Returns ``(fd, offset_after_header)`` or ``None`` if the file cannot be opened.
    """
    limit = MAX_LAUNCH_LOG_BYTES if max_log_bytes is None else max(64, int(max_log_bytes))
    parts: list[bytes] = []
    if header:
        parts.append(f"\n=== {header} ===\n".encode("utf-8", errors="replace"))
    for line in details or ():
        if line:
            parts.append(f"{line}\n".encode("utf-8", errors="replace"))
    payload = b"".join(parts)

    offset = append_bounded_log(log_path, payload, max_bytes=limit)
    if offset is None:
        return None

    try:
        fd = open_safe_log_fd(log_path, os.O_WRONLY | os.O_APPEND, create_dir=False, mode=0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        return fd, offset
    except OSError:
        return None


def append_log_line(
    log_path: Path | None,
    line: str,
    *,
    max_log_bytes: int | None = None,
) -> None:
    """Best-effort append of a diagnostic line to ``log_path`` (locked and size-bounded)."""
    if log_path is None:
        return
    limit = MAX_LAUNCH_LOG_BYTES if max_log_bytes is None else max(64, int(max_log_bytes))
    append_bounded_log(log_path, f"{line}\n", max_bytes=limit)


def read_log_snippet(log_path: Path, offset: int, *, max_lines: int = 8) -> str:
    """Read lines written to ``log_path`` since ``offset``, safely via ``dir_fd`` (#233)."""
    from bui.core.fileutils import sanitize_terminal_text

    try:
        rfd = open_safe_log_fd(log_path, os.O_RDONLY, create_dir=False)
        with os.fdopen(rfd, "rb") as f:
            f.seek(max(0, offset))
            chunk = f.read(16384)
    except OSError:
        return ""
    text = sanitize_terminal_text(chunk.decode("utf-8", errors="replace"), preserve_newlines=True).strip()
    if not text:
        return ""
    lines = [line for line in text.splitlines() if line.strip()]
    return "\n".join(lines[-max_lines:])


__all__ = [
    "BoundedLogRelay",
    "DEFAULT_MAX_LOG_BYTES",
    "MAX_LAUNCH_LOG_BYTES",
    "TRANSIENT_HELPER_FILENAMES",
    "_BoundedLogRelay",
    "acquire_log_lock",
    "append_bounded_log",
    "append_log_line",
    "clear_safe_log",
    "open_bounded_log",
    "open_safe_log_fd",
    "open_verified_log_dir_fd",
    "read_log_snippet",
]
