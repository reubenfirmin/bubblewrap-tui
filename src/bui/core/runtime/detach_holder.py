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
import importlib
import importlib.util
import os
import select
import shutil
import signal
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _load_sibling_launch_log():
    """Load the canonical ``launch_log.py`` module without importing ``bui.*`` under ``python3 -I`` (#274)."""
    if __package__ == "bui.core.runtime":
        return importlib.import_module(".launch_log", __package__)
    existing = sys.modules.get("bui.core.runtime.launch_log")
    if existing is not None:
        return existing
    cached = sys.modules.get("_bui_detach_launch_log")
    if cached is not None:
        return cached
    sibling = Path(__file__).resolve().with_name("launch_log.py")
    spec = importlib.util.spec_from_file_location("_bui_detach_launch_log", sibling)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not locate sibling launch_log module at {sibling}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_bui_detach_launch_log"] = mod
    spec.loader.exec_module(mod)
    return mod


_launch_log = _load_sibling_launch_log()
DEFAULT_MAX_LOG_BYTES = _launch_log.DEFAULT_MAX_LOG_BYTES
TRANSIENT_HELPER_FILENAMES = _launch_log.TRANSIENT_HELPER_FILENAMES
_AUDIT_HELPER_FILENAMES = TRANSIENT_HELPER_FILENAMES
open_verified_log_dir_fd = _launch_log.open_verified_log_dir_fd
open_safe_log_fd = _launch_log.open_safe_log_fd
acquire_log_lock = _launch_log.acquire_log_lock
clear_safe_log = _launch_log.clear_safe_log
_BoundedLogRelay = _launch_log._BoundedLogRelay
append_bounded_log = _launch_log.append_bounded_log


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


# Backwards-compatible lazy re-exports for host-side spawner (#274).
# Kept lazy via PEP 562 so ``python3 -I detach_holder.py`` imports zero bui.*
_HOST_LAUNCHER_EXPORTS = frozenset({
    "_open_verified_terminate_pidfd",
    "_reap_unready_holder",
    "_wait_for_ready",
    "spawn_detach_holder",
})


def __getattr__(name: str) -> Any:
    if name in _HOST_LAUNCHER_EXPORTS:
        from bui.core.runtime import detach_launcher

        return getattr(detach_launcher, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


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
