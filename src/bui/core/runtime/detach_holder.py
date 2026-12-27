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
import os
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_MAX_LOG_BYTES = 1024 * 1024  # 1 MiB continuous cap for detached launch.log (#204)


class _BoundedLogRelay:
    """Continuously write detached child output to ``log_path`` capped at ``max_bytes`` (#204)."""

    def __init__(self, log_path: Path, max_bytes: int = DEFAULT_MAX_LOG_BYTES) -> None:
        self.log_path = log_path
        self.max_bytes = max(64, int(max_bytes))
        self._fd: int | None = None
        self._size: int = 0
        self._open_append()

    def _open_append(self) -> None:
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if self.log_path.is_symlink():
                return
            fd = os.open(str(self.log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND | o_nofollow, 0o600)
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            self._fd = fd
            self._size = os.fstat(fd).st_size
        except OSError:
            self._fd = None
            self._size = 0

    def _rotate_with_new(self, incoming: bytes) -> None:
        self.close()
        keep_target = max(1, self.max_bytes // 2)
        if len(incoming) >= keep_target:
            tail = incoming[-keep_target:]
            nl = tail.find(b"\n")
            kept = tail[nl + 1 :] if nl != -1 else tail
        else:
            o_nofollow = getattr(os, "O_NOFOLLOW", 0)
            existing_budget = keep_target - len(incoming)
            existing_tail = b""
            try:
                rfd = os.open(str(self.log_path), os.O_RDONLY | o_nofollow)
                try:
                    fsize = os.fstat(rfd).st_size
                    start = max(0, fsize - existing_budget)
                    if start > 0:
                        os.lseek(rfd, start, os.SEEK_SET)
                    chunks: list[bytes] = []
                    rem = existing_budget
                    while rem > 0:
                        part = os.read(rfd, min(65536, rem))
                        if not part:
                            break
                        chunks.append(part)
                        rem -= len(part)
                    existing_tail = b"".join(chunks)
                finally:
                    os.close(rfd)
            except OSError:
                existing_tail = b""
            nl = existing_tail.find(b"\n")
            kept = (existing_tail[nl + 1 :] if nl != -1 else b"") + incoming

        try:
            tmp_fd, tmp_name = tempfile.mkstemp(dir=str(self.log_path.parent), prefix=".launch-log-")
            try:
                os.fchmod(tmp_fd, 0o600)
                view = memoryview(kept)
                written = 0
                while written < len(view):
                    written += os.write(tmp_fd, view[written:])
                os.close(tmp_fd)
                tmp_fd = -1
                os.replace(tmp_name, self.log_path)
            except Exception:
                if tmp_fd != -1:
                    try:
                        os.close(tmp_fd)
                    except OSError:
                        pass
                try:
                    Path(tmp_name).unlink(missing_ok=True)
                except OSError:
                    pass
        except OSError:
            pass
        self._open_append()

    def write(self, data: bytes) -> None:
        if not data:
            return
        if self._fd is None:
            self._open_append()
            if self._fd is None:
                return
        if self._size + len(data) > self.max_bytes:
            self._rotate_with_new(data)
            return
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(self._fd, view[written:])
            self._size += written
        except OSError:
            self.close()

    def close(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None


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


def _cleanup_path(raw: str) -> None:
    p = Path(raw)
    try:
        if p.is_symlink() or p.is_file() or p.is_socket():
            p.unlink(missing_ok=True)
        elif p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
        else:
            p.unlink(missing_ok=True)
    except OSError:
        pass


def _run_git_quarantine(snapshot_path: str, log_path: str | None) -> None:
    """Quarantine any newly created ``.git`` entries after a detached sandbox exits (#188)."""
    snap_file = Path(snapshot_path)
    try:
        try:
            from bui.core.git_protect import load_git_snapshot_file, quarantine_new_git_entries
        except ImportError:
            src_root = str(Path(__file__).resolve().parents[3])
            if src_root not in sys.path:
                sys.path.insert(0, src_root)
            from bui.core.git_protect import load_git_snapshot_file, quarantine_new_git_entries

        if not snap_file.is_file():
            return
        snapshot = load_git_snapshot_file(snap_file)
        quarantined = quarantine_new_git_entries(snapshot)
        if quarantined and log_path:
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            try:
                with open(log_path, "a", encoding="utf-8") as f:
                    for orig, q_path, notes in quarantined:
                        suffix = f" [{'; '.join(notes)}]" if notes else ""
                        f.write(
                            f"[bui] [{ts}] Quarantined new .git created in detached sandbox: "
                            f"{orig} -> {q_path}{suffix}\n"
                        )
            except OSError:
                pass
    except Exception as e:
        if log_path:
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            try:
                with open(log_path, "a", encoding="utf-8") as f:
                    f.write(f"[bui] [{ts}] Warning: detached .git quarantine failed: {e}\n")
            except OSError:
                pass
    finally:
        try:
            snap_file.unlink(missing_ok=True)
        except OSError:
            pass


def spawn_detach_holder(
    pid: int,
    *,
    hold_fds: tuple[int, ...] = (),
    cleanup_paths: tuple[str, ...] = (),
    terminate_pids: tuple[int, ...] = (),
    log_path: Path | None = None,
    min_exit_log_seconds: float = 0.0,
    git_snapshot_path: str | None = None,
    log_pipe_fd: int | None = None,
    max_log_bytes: int = DEFAULT_MAX_LOG_BYTES,
) -> subprocess.Popen[bytes] | None:
    """Spawn a detached holder process watching ``pid`` and holding ``hold_fds``.

    Returns the holder ``Popen`` on success, or ``None`` if there is nothing
    to hold, relay, quarantine, terminate, or clean up. The caller remains
    responsible for closing its own copies of ``hold_fds`` and ``log_pipe_fd``
    after this call returns.
    """
    valid_hold_fds = tuple(fd for fd in hold_fds if fd is not None)
    valid_paths = tuple(p for p in cleanup_paths if p)
    valid_term_pids = tuple(int(p) for p in terminate_pids if p and int(p) > 0)
    valid_git_snapshot = git_snapshot_path if git_snapshot_path else None
    if (
        not valid_hold_fds
        and not valid_paths
        and not valid_term_pids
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

    cmd = [sys.executable, str(Path(__file__).resolve()), "--pid", str(pid)]
    if watch_pidfd is not None:
        cmd.extend(["--watch-pidfd", str(watch_pidfd)])
    for fd in valid_hold_fds:
        cmd.extend(["--hold-fd", str(fd)])
    for path_str in valid_paths:
        cmd.extend(["--cleanup", path_str])
    for term_pid in valid_term_pids:
        cmd.extend(["--terminate-pid", str(term_pid)])
    if valid_git_snapshot is not None:
        cmd.extend(["--git-snapshot", valid_git_snapshot])
    if log_pipe_fd is not None:
        cmd.extend(["--log-pipe-fd", str(log_pipe_fd), "--max-log-bytes", str(max(64, int(max_log_bytes)))])
    if log_path is not None:
        cmd.extend(["--log-path", str(log_path)])
        if min_exit_log_seconds > 0:
            cmd.extend(["--min-exit-log-seconds", f"{min_exit_log_seconds:.3f}"])

    pass_fds = (
        valid_hold_fds
        + ((watch_pidfd,) if watch_pidfd is not None else ())
        + ((log_pipe_fd,) if log_pipe_fd is not None else ())
    )
    try:
        return subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
            pass_fds=pass_fds,
        )
    except OSError:
        return None
    finally:
        if watch_pidfd is not None:
            try:
                os.close(watch_pidfd)
            except OSError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="bui detached sandbox lifecycle holder")
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--watch-pidfd", type=int, default=None)
    parser.add_argument("--hold-fd", type=int, action="append", default=[])
    parser.add_argument("--cleanup", action="append", default=[])
    parser.add_argument("--terminate-pid", type=int, action="append", default=[])
    parser.add_argument("--git-snapshot", default=None)
    parser.add_argument("--log-pipe-fd", type=int, default=None)
    parser.add_argument("--max-log-bytes", type=int, default=DEFAULT_MAX_LOG_BYTES)
    parser.add_argument("--log-path", default=None)
    parser.add_argument("--min-exit-log-seconds", type=float, default=0.0)
    args = parser.parse_args(argv)

    started = time.monotonic()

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

    # Terminate detached helper processes (e.g. pw-container SecurityContext holders)
    for term_pid in args.terminate_pid:
        if term_pid > 0:
            try:
                os.kill(term_pid, signal.SIGTERM)
            except OSError:
                pass

    if args.git_snapshot:
        _run_git_quarantine(args.git_snapshot, args.log_path)

    if (args.hold_fd or args.terminate_pid) and args.cleanup:
        # Give helper daemons a brief moment to react before unlinking sockets/dirs
        time.sleep(0.1)

    for path_str in args.cleanup:
        _cleanup_path(path_str)

    elapsed = time.monotonic() - started
    if args.log_path and elapsed >= args.min_exit_log_seconds:
        try:
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            with open(args.log_path, "a", encoding="utf-8") as f:
                f.write(f"[bui] [{ts}] Detached sandbox (pid={args.pid}) exited after {elapsed:.1f}s\n")
        except OSError:
            pass

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
