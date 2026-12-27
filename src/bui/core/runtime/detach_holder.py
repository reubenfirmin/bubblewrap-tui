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
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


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


def spawn_detach_holder(
    pid: int,
    *,
    hold_fds: tuple[int, ...] = (),
    cleanup_paths: tuple[str, ...] = (),
    log_path: Path | None = None,
    min_exit_log_seconds: float = 0.0,
) -> subprocess.Popen[bytes] | None:
    """Spawn a detached holder process watching ``pid`` and holding ``hold_fds``.

    Returns the holder ``Popen`` on success, or ``None`` if there is nothing
    to hold or clean up. The caller remains responsible for closing its own
    copies of ``hold_fds`` after this call returns.
    """
    valid_hold_fds = tuple(fd for fd in hold_fds if fd is not None)
    valid_paths = tuple(p for p in cleanup_paths if p)
    if not valid_hold_fds and not valid_paths:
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
    if log_path is not None:
        cmd.extend(["--log-path", str(log_path)])
        if min_exit_log_seconds > 0:
            cmd.extend(["--min-exit-log-seconds", f"{min_exit_log_seconds:.3f}"])

    pass_fds = valid_hold_fds + ((watch_pidfd,) if watch_pidfd is not None else ())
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
    parser.add_argument("--log-path", default=None)
    parser.add_argument("--min-exit-log-seconds", type=float, default=0.0)
    args = parser.parse_args(argv)

    started = time.monotonic()

    if args.watch_pidfd is not None:
        _wait_for_pidfd(args.watch_pidfd)
    else:
        _wait_for_pid_poll(args.pid)

    # Close held lifecycle FDs first so xdg-dbus-proxy & Wayland security context tear down cleanly
    for fd in args.hold_fd:
        try:
            os.close(fd)
        except OSError:
            pass

    if args.hold_fd and args.cleanup:
        # Give xdg-dbus-proxy a brief moment to react to EOF before unlinking its dir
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
