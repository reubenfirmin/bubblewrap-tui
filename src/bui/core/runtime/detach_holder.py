#!/usr/bin/env python3
"""Lightweight detached lifecycle holder for bui sandboxes.

Why this exists:
    ``pasta`` calls ``close_range()`` on startup to close all inherited file
    descriptors > 2, and ``bwrap`` also closes inherited FDs unless explicitly
    whitelisted. Passing ``xdg-dbus-proxy``'s sync pipe or Sway's
    ``wp_security_context_v1`` close pipe directly into ``pasta`` / ``bwrap``
    therefore causes both helper daemons to tear down immediately on launch.

    Instead, ``_run_detached()`` spawns this tiny stdlib-only holder process
    with those lifecycle write FDs kept open. The holder sleeps with zero CPU
    on the sandbox root process's ``pidfd`` (or polls ``os.kill(pid, 0)`` as a
    fallback). As soon as the detached sandbox exits, the holder closes the
    held FDs (letting ``xdg-dbus-proxy`` and the Wayland security context exit
    cleanly) and removes temporary runtime socket/file directories.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import fcntl
import os
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_MAX_LOG_BYTES = 1024 * 1024  # 1 MiB continuous cap for detached launch.log (#204)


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


def _relay_log_and_wait(
    *,
    pid: int,
    watch_pidfd: int | None,
    log_pipe_fd: int,
    log_path: str | None,
    max_log_bytes: int,
) -> None:
    """Zero-CPU select loop relaying detached child output with a live size cap until exit."""
    relay = _BoundedLogRelay(Path(log_path), max_log_bytes) if log_path else None
    pid_exited = False
    pipe_open = True
    try:
        try:
            os.set_blocking(log_pipe_fd, False)
        except OSError:
            pass
        while pipe_open or not pid_exited:
            read_fds: list[int] = []
            if pipe_open:
                read_fds.append(log_pipe_fd)
            if not pid_exited and watch_pidfd is not None:
                read_fds.append(watch_pidfd)
            timeout = None if (watch_pidfd is not None or pid_exited) else 0.5
            try:
                ready, _, _ = select.select(read_fds, [], [], timeout)
            except InterruptedError:
                continue
            except OSError:
                break

            if pipe_open and log_pipe_fd in ready:
                try:
                    chunk = os.read(log_pipe_fd, 65536)
                except BlockingIOError:
                    chunk = b""
                except OSError:
                    chunk = b""
                    pipe_open = False
                else:
                    if not chunk:
                        pipe_open = False
                    elif relay is not None:
                        relay.write(chunk)

            if not pid_exited:
                if watch_pidfd is not None and watch_pidfd in ready:
                    pid_exited = True
                elif watch_pidfd is None:
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        pid_exited = True
                    except PermissionError:
                        pass
    finally:
        if relay is not None:
            relay.close()
        try:
            os.close(log_pipe_fd)
        except OSError:
            pass
        if watch_pidfd is not None:
            try:
                os.close(watch_pidfd)
            except OSError:
                pass


def _wait_for_pidfd(pidfd: int) -> None:
    """Block with zero CPU until ``pidfd`` becomes readable (process exited)."""
    try:
        while True:
            try:
                ready, _, _ = select.select([pidfd], [], [])
                if ready:
                    return
            except InterruptedError:
                continue
    except OSError:
        return
    finally:
        try:
            os.close(pidfd)
        except OSError:
            pass


def _wait_for_pid_poll(pid: int) -> None:
    """Fallback wait loop when ``pidfd_open`` is unavailable."""
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            # Process still exists (unlikely for our own child)
            pass
        time.sleep(0.5)


_AUDIT_HELPER_FILENAMES = frozenset({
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


def _cleanup_path(raw: str) -> None:
    p = Path(raw)
    try:
        if p.is_symlink() or p.is_file() or p.is_socket():
            p.unlink(missing_ok=True)
            if p.parent.name.startswith("bui-audit-"):
                try:
                    p.parent.rmdir()
                except OSError:
                    pass
        elif p.is_dir():
            if p.name.startswith("bui-audit-"):
                # Unlink known transient helpers then rmdir only when empty so
                # retained audit.pcap and unrelated files survive (#232).
                for hname in _AUDIT_HELPER_FILENAMES:
                    try:
                        (p / hname).unlink(missing_ok=True)
                    except OSError:
                        pass
                p.rmdir()
            else:
                shutil.rmtree(p, ignore_errors=True)
        else:
            p.unlink(missing_ok=True)
    except OSError:
        pass


def _run_git_quarantine(
    snapshot_path: str,
    log_path: str | None,
    *,
    max_log_bytes: int = DEFAULT_MAX_LOG_BYTES,
) -> None:
    """Quarantine any newly created ``.git`` entries after a detached sandbox exits (#188)."""
    snap_file = Path(snapshot_path)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _log_lines(lines: list[str]) -> None:
        if not log_path or not lines:
            return
        append_bounded_log(Path(log_path), "\n".join(lines) + "\n", max_bytes=max_log_bytes)

    try:
        try:
            from bui.core.git_protect import load_git_snapshot_file, quarantine_new_git_entries
        except ImportError:
            src_root = str(Path(__file__).resolve().parents[3])
            if src_root not in sys.path:
                sys.path.insert(0, src_root)
            from bui.core.git_protect import load_git_snapshot_file, quarantine_new_git_entries

        if not snap_file.is_file():
            _log_lines([
                f"[bui] [{ts}] Warning: detached .git quarantine snapshot missing ({snap_file}); "
                "post-exit scan did not run"
            ])
            return
        snapshot = load_git_snapshot_file(snap_file)
        scan_diags: list[str] = []
        quarantined = quarantine_new_git_entries(snapshot, diagnostics=scan_diags)
        lines: list[str] = []
        for orig, q_path, notes in quarantined:
            suffix = f" [{'; '.join(notes)}]" if notes else ""
            lines.append(
                f"[bui] [{ts}] Quarantined new .git created in detached sandbox: "
                f"{orig} -> {q_path}{suffix}"
            )
        for diag in scan_diags:
            lines.append(f"[bui] [{ts}] Warning: detached .git quarantine incomplete: {diag}")
        _log_lines(lines)
    except Exception as e:
        _log_lines([f"[bui] [{ts}] Warning: detached .git quarantine failed: {e}"])
    finally:
        try:
            snap_file.unlink(missing_ok=True)
        except OSError:
            pass


def parse_terminate_target(raw: int | str) -> tuple[int, int | None]:
    """Parse ``<pid>`` or ``<pid>:<starttime>`` into ``(pid, expected_starttime)`` (#191)."""
    if isinstance(raw, bool):
        raise ValueError(f"Invalid terminate target: {raw!r}")
    if isinstance(raw, int):
        if raw <= 0:
            raise ValueError(f"Invalid terminate PID: {raw!r}")
        return raw, None
    if not isinstance(raw, str):
        raise ValueError(f"Invalid terminate target: {raw!r}")
    token = raw.strip()
    if ":" in token:
        pid_s, start_s = token.split(":", 1)
        if not pid_s.isdigit() or not start_s.isdigit():
            raise ValueError(f"Invalid terminate target {raw!r}: expected '<pid>:<starttime>'")
        pid = int(pid_s)
        starttime = int(start_s)
        if pid <= 0 or starttime < 0:
            raise ValueError(f"Invalid terminate target {raw!r}")
        return pid, starttime
    if not token.isdigit():
        raise ValueError(f"Invalid terminate target {raw!r}")
    pid = int(token)
    if pid <= 0:
        raise ValueError(f"Invalid terminate target {raw!r}")
    return pid, None


def format_terminate_target(pid: int, starttime: int | None) -> str:
    """Format a helper PID + optional ``starttime`` token for ``detach_holder``."""
    return f"{pid}:{starttime}" if starttime is not None else str(pid)


_REAL_OS_KILL = os.kill


def _read_pid_starttime_stdlib(pid: int, *, proc_root: Path = Path("/proc")) -> int | None:
    """Pure-stdlib reader for ``/proc/<pid>/stat`` starttime (works under ``python3 -I``)."""
    if pid <= 0:
        return None
    try:
        stat_text = (proc_root / str(pid) / "stat").read_text(encoding="utf-8")
    except OSError:
        return None
    rparen = stat_text.rfind(")")
    if rparen == -1:
        return None
    fields = stat_text[rparen + 2 :].split()
    if len(fields) > 19 and fields[19].isdigit():
        return int(fields[19])
    return None


def terminate_verified_pid(
    pid: int,
    expected_starttime: int | None,
    *,
    proc_root: Path = Path("/proc"),
) -> bool:
    """Send ``SIGTERM`` only if ``/proc/<pid>/stat`` starttime matches ``expected_starttime`` (#191, #259).

    Pure stdlib (safe under ``python3 -I``). Refuses to signal bare unverified
    PIDs (``expected_starttime is None``) and uses ``pidfd_open`` + post-open
    verification on real ``/proc`` so PID reuse can never terminate an unrelated
    host process.
    """
    if pid <= 0 or expected_starttime is None:
        return False
    actual = _read_pid_starttime_stdlib(pid, proc_root=proc_root)
    if actual is None or actual != expected_starttime:
        return False

    pidfd_open = getattr(os, "pidfd_open", None)
    pidfd_send = getattr(signal, "pidfd_send_signal", None)
    if (
        proc_root == Path("/proc")
        and os.kill is _REAL_OS_KILL
        and callable(pidfd_open)
        and callable(pidfd_send)
    ):
        pfd: int | None = None
        try:
            pfd = int(pidfd_open(pid, 0))
            if _read_pid_starttime_stdlib(pid, proc_root=proc_root) != expected_starttime:
                return False
            pidfd_send(pfd, signal.SIGTERM)
            return True
        except OSError:
            return False
        finally:
            if pfd is not None:
                try:
                    os.close(pfd)
                except OSError:
                    pass

    try:
        os.kill(pid, signal.SIGTERM)
        return True
    except OSError:
        return False


def _open_verified_terminate_pidfd(pid: int, expected_starttime: int) -> int | None:
    """Open an inheritable ``pidfd`` for ``pid`` verified against ``expected_starttime``."""
    import errno

    from bui.core.runtime.registry import read_pid_starttime

    pidfd_open = getattr(os, "pidfd_open", None)
    if not callable(pidfd_open):
        return None
    try:
        pfd = int(pidfd_open(pid, 0))
    except OSError as e:
        if e.errno == errno.ESRCH:
            return -1  # already exited
        return None
    # Re-verify starttime AFTER opening pidfd to close the PID-reuse race.
    if read_pid_starttime(pid) != expected_starttime:
        try:
            os.close(pfd)
        except OSError:
            pass
        return -1
    os.set_inheritable(pfd, True)
    return pfd


def _signal_ready(ready_fd: int | None) -> None:
    """Confirm to the parent launcher that the holder has initialized and owns cleanup (#208)."""
    if ready_fd is None:
        return
    try:
        try:
            os.write(ready_fd, b"OK\n")
        except OSError:
            pass
    finally:
        try:
            os.close(ready_fd)
        except OSError:
            pass


def _wait_for_ready(
    ready_r: int,
    proc: subprocess.Popen[bytes],
    timeout: float,
) -> bool:
    """Wait until the spawned holder writes ``b'OK'`` or fails/times out (#208)."""
    deadline = time.monotonic() + max(0.05, float(timeout))
    buf = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            readable, _, _ = select.select([ready_r], [], [], remaining)
        except InterruptedError:
            continue
        except OSError:
            return False
        if not readable:
            return False
        try:
            chunk = os.read(ready_r, 64)
        except InterruptedError:
            continue
        except OSError:
            return False
        if not chunk:
            return b"OK" in buf
        buf.extend(chunk)
        if b"OK" in buf:
            return proc.poll() is None


def _reap_unready_holder(proc: subprocess.Popen[bytes]) -> None:
    """Terminate and reap a detach holder that failed to confirm readiness (#208)."""
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass


def spawn_detach_holder(
    pid: int,
    *,
    hold_fds: tuple[int, ...] = (),
    cleanup_paths: tuple[str, ...] = (),
    terminate_pids: tuple[int | str, ...] = (),
    log_path: Path | None = None,
    min_exit_log_seconds: float = 0.0,
    git_snapshot_path: str | None = None,
    log_pipe_fd: int | None = None,
    max_log_bytes: int = DEFAULT_MAX_LOG_BYTES,
    ready_timeout: float = 2.0,
) -> subprocess.Popen[bytes] | None:
    """Spawn a detached holder process watching ``pid`` and holding ``hold_fds``.

    Returns the holder ``Popen`` on success, or ``None`` if there is nothing
    to hold, relay, quarantine, terminate, or clean up. The caller remains
    responsible for closing its own copies of ``hold_fds`` and ``log_pipe_fd``
    after this call returns.
    """
    from bui.core.runtime.registry import read_pid_starttime

    valid_hold_fds = tuple(fd for fd in hold_fds if fd is not None)
    valid_paths = tuple(p for p in cleanup_paths if p)
    parsed_targets: list[tuple[int, int | None]] = []
    for raw_target in terminate_pids:
        if not raw_target:
            continue
        try:
            parsed_targets.append(parse_terminate_target(raw_target))
        except ValueError:
            continue
    valid_git_snapshot = git_snapshot_path if git_snapshot_path else None
    if (
        not valid_hold_fds
        and not valid_paths
        and not parsed_targets
        and not valid_git_snapshot
        and log_pipe_fd is None
    ):
        return None

    watch_pidfd: int | None = None
    pidfd_open = getattr(os, "pidfd_open", None)
    if callable(pidfd_open):
        try:
            watch_pidfd = int(pidfd_open(pid, 0))
            os.set_inheritable(watch_pidfd, True)
        except OSError:
            watch_pidfd = None

    term_pidfds: list[int] = []
    term_tokens: list[str] = []
    for term_pid, expected_start in parsed_targets:
        # Never backfill starttime for bare PIDs: only original verified <pid>:<starttime>
        # identities can safely target a helper process without PID-reuse hazards (#259).
        if expected_start is None:
            continue
        pfd = _open_verified_terminate_pidfd(term_pid, expected_start)
        if pfd == -1:
            continue  # exited or PID already reused
        if pfd is not None:
            term_pidfds.append(pfd)
        else:
            term_tokens.append(format_terminate_target(term_pid, expected_start))

    if (
        not valid_hold_fds
        and not valid_paths
        and not term_pidfds
        and not term_tokens
        and not valid_git_snapshot
        and log_pipe_fd is None
    ):
        if watch_pidfd is not None:
            try:
                os.close(watch_pidfd)
            except OSError:
                pass
        return None

    cmd = [sys.executable, "-I", str(Path(__file__).resolve()), "--pid", str(pid)]
    if watch_pidfd is not None:
        cmd.extend(["--watch-pidfd", str(watch_pidfd)])
    for fd in valid_hold_fds:
        cmd.extend(["--hold-fd", str(fd)])
    for path_str in valid_paths:
        cmd.extend(["--cleanup", path_str])
    for term_pfd in term_pidfds:
        cmd.extend(["--terminate-pidfd", str(term_pfd)])
    for token in term_tokens:
        cmd.extend(["--terminate-pid", token])
    if valid_git_snapshot is not None:
        cmd.extend(["--git-snapshot", valid_git_snapshot])
    if log_pipe_fd is not None:
        cmd.extend(["--log-pipe-fd", str(log_pipe_fd)])
    if log_path is not None:
        cmd.extend([
            "--log-path", str(log_path),
            "--max-log-bytes", str(max(64, int(max_log_bytes))),
        ])
        if min_exit_log_seconds > 0:
            cmd.extend(["--min-exit-log-seconds", f"{min_exit_log_seconds:.3f}"])
    elif log_pipe_fd is not None:
        cmd.extend(["--max-log-bytes", str(max(64, int(max_log_bytes)))])

    ready_r: int | None = None
    ready_w: int | None = None
    try:
        ready_r, ready_w = os.pipe()
        os.set_inheritable(ready_w, True)
    except OSError:
        if ready_r is not None:
            try:
                os.close(ready_r)
            except OSError:
                pass
        if ready_w is not None:
            try:
                os.close(ready_w)
            except OSError:
                pass
        for fd_to_close in term_pidfds + ([watch_pidfd] if watch_pidfd is not None else []):
            try:
                os.close(fd_to_close)
            except OSError:
                pass
        return None

    cmd.extend(["--ready-fd", str(ready_w)])

    pass_fds = (
        valid_hold_fds
        + tuple(term_pidfds)
        + ((watch_pidfd,) if watch_pidfd is not None else ())
        + ((log_pipe_fd,) if log_pipe_fd is not None else ())
        + (ready_w,)
    )
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
            pass_fds=pass_fds,
        )
        # Close parent's write end immediately so EOF is observed if holder exits early.
        try:
            os.close(ready_w)
        except OSError:
            pass
        ready_w = None

        if not _wait_for_ready(ready_r, proc, ready_timeout):
            _reap_unready_holder(proc)
            return None
        return proc
    except OSError:
        if proc is not None:
            _reap_unready_holder(proc)
        return None
    finally:
        for fd_to_close in (
            term_pidfds
            + ([watch_pidfd] if watch_pidfd is not None else [])
            + ([ready_r] if ready_r is not None else [])
            + ([ready_w] if ready_w is not None else [])
        ):
            try:
                os.close(fd_to_close)
            except OSError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="bui detached sandbox lifecycle holder")
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--watch-pidfd", type=int, default=None)
    parser.add_argument("--hold-fd", type=int, action="append", default=[])
    parser.add_argument("--cleanup", action="append", default=[])
    parser.add_argument("--terminate-pidfd", type=int, action="append", default=[])
    parser.add_argument("--terminate-pid", type=str, action="append", default=[])
    parser.add_argument("--git-snapshot", default=None)
    parser.add_argument("--log-pipe-fd", type=int, default=None)
    parser.add_argument("--max-log-bytes", type=int, default=DEFAULT_MAX_LOG_BYTES)
    parser.add_argument("--log-path", default=None)
    parser.add_argument("--min-exit-log-seconds", type=float, default=0.0)
    parser.add_argument("--ready-fd", type=int, default=None)
    args = parser.parse_args(argv)

    started = time.monotonic()
    _signal_ready(args.ready_fd)

    if args.log_pipe_fd is not None:
        _relay_log_and_wait(
            pid=args.pid,
            watch_pidfd=args.watch_pidfd,
            log_pipe_fd=args.log_pipe_fd,
            log_path=args.log_path,
            max_log_bytes=args.max_log_bytes,
        )
    elif args.watch_pidfd is not None:
        _wait_for_pidfd(args.watch_pidfd)
    else:
        _wait_for_pid_poll(args.pid)

    # Close held lifecycle FDs first so xdg-dbus-proxy & Wayland security context tear down cleanly
    for fd in args.hold_fd:
        try:
            os.close(fd)
        except OSError:
            pass

    # Terminate detached helper processes via pidfd (preferred) or verified <pid>:<starttime> (#191)
    pidfd_send = getattr(signal, "pidfd_send_signal", None)
    for term_pfd in args.terminate_pidfd:
        try:
            if callable(pidfd_send):
                pidfd_send(term_pfd, signal.SIGTERM)
        except OSError:
            pass
        finally:
            try:
                os.close(term_pfd)
            except OSError:
                pass

    for raw_target in args.terminate_pid:
        try:
            term_pid, expected_start = parse_terminate_target(raw_target)
        except ValueError:
            continue
        terminate_verified_pid(term_pid, expected_start)

    if args.git_snapshot:
        _run_git_quarantine(args.git_snapshot, args.log_path, max_log_bytes=args.max_log_bytes)

    if (args.hold_fd or args.terminate_pidfd or args.terminate_pid) and args.cleanup:
        # Give helper daemons a brief moment to react before unlinking sockets/dirs
        time.sleep(0.1)

    for path_str in args.cleanup:
        _cleanup_path(path_str)

    elapsed = time.monotonic() - started
    if args.log_path and elapsed >= args.min_exit_log_seconds:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        append_bounded_log(
            Path(args.log_path),
            f"[bui] [{ts}] Detached sandbox (pid={args.pid}) exited after {elapsed:.1f}s\n",
            max_bytes=args.max_log_bytes,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
