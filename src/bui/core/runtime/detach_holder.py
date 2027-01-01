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
import signal
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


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


def _load_sibling_fs_tree():
    """Load the canonical ``primitives/fs_tree.py`` without importing ``bui.*`` under ``python3 -I`` (#376)."""
    existing = sys.modules.get("bui.core.primitives.fs_tree")
    if existing is not None:
        return existing
    cached = sys.modules.get("_bui_detach_fs_tree")
    if cached is not None:
        return cached
    target = Path(__file__).resolve().parents[1] / "primitives" / "fs_tree.py"
    spec = importlib.util.spec_from_file_location("_bui_detach_fs_tree", target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not locate primitives/fs_tree.py at {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_bui_detach_fs_tree"] = mod
    spec.loader.exec_module(mod)
    return mod


_fs_tree = _load_sibling_fs_tree()
safe_rmtree = _fs_tree.safe_rmtree
POST_EXIT_LOG_DRAIN_SECONDS = 1.5


def _is_watched_pid_alive(pid: int, expected_starttime: int | None) -> bool:
    """Return True only if ``pid`` is alive AND matches ``expected_starttime`` (if provided, #376)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        if expected_starttime is None:
            return True
    if expected_starttime is not None:
        actual = _read_pid_starttime_stdlib(pid)
        if actual is None or actual != expected_starttime:
            return False
    return True


def _relay_log_and_wait(
    *,
    pid: int,
    watch_pidfd: int | None,
    log_pipe_fd: int,
    log_path: str | None,
    max_log_bytes: int,
    pid_starttime: int | None = None,
    post_exit_drain_seconds: float = POST_EXIT_LOG_DRAIN_SECONDS,
    should_stop: Callable[[], bool] | None = None,
    stop_fd: int | None = None,
) -> None:
    """Zero-CPU select loop relaying detached child output with bounded post-exit drain and signal stop (#376)."""
    relay = _BoundedLogRelay(Path(log_path), max_log_bytes) if log_path else None
    pid_exited = False
    pipe_open = True
    drain_deadline: float | None = None
    try:
        try:
            os.set_blocking(log_pipe_fd, False)
        except OSError:
            pass
        while pipe_open or not pid_exited:
            if should_stop is not None and should_stop():
                break
            if pid_exited and drain_deadline is not None:
                rem = drain_deadline - time.monotonic()
                if rem <= 0:
                    break
            else:
                rem = None

            read_fds: list[int] = []
            if pipe_open:
                read_fds.append(log_pipe_fd)
            if not pid_exited and watch_pidfd is not None:
                read_fds.append(watch_pidfd)
            if not read_fds:
                break
            if stop_fd is not None:
                read_fds.append(stop_fd)

            if rem is not None:
                timeout: float | None = min(rem, 0.25)
            elif watch_pidfd is not None:
                timeout = None
            else:
                timeout = 0.5

            try:
                ready, _, _ = select.select(read_fds, [], [], timeout)
            except InterruptedError:
                if should_stop is not None and should_stop():
                    break
                continue
            except OSError:
                break

            if stop_fd is not None and stop_fd in ready:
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
                elif watch_pidfd is None and not _is_watched_pid_alive(pid, pid_starttime):
                    pid_exited = True
                if pid_exited and drain_deadline is None:
                    drain_deadline = time.monotonic() + max(0.0, float(post_exit_drain_seconds))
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


def _wait_for_pidfd(
    pidfd: int,
    *,
    should_stop: Callable[[], bool] | None = None,
    stop_fd: int | None = None,
) -> None:
    """Block with zero CPU until ``pidfd`` becomes readable (process exited) or stop signal fires (#376)."""
    read_fds = [pidfd] if stop_fd is None else [pidfd, stop_fd]
    try:
        while True:
            if should_stop is not None and should_stop():
                return
            try:
                ready, _, _ = select.select(read_fds, [], [])
                if ready:
                    return
            except InterruptedError:
                if should_stop is not None and should_stop():
                    return
                continue
    except OSError:
        return
    finally:
        try:
            os.close(pidfd)
        except OSError:
            pass


def _wait_for_pid_poll(
    pid: int,
    *,
    pid_starttime: int | None = None,
    should_stop: Callable[[], bool] | None = None,
    stop_fd: int | None = None,
) -> None:
    """Fallback wait loop when ``pidfd_open`` is unavailable, verifying ``pid_starttime`` (#376)."""
    while True:
        if should_stop is not None and should_stop():
            return
        if not _is_watched_pid_alive(pid, pid_starttime):
            return
        if stop_fd is not None:
            ready, _, _ = select.select([stop_fd], [], [], 0.5)
            if ready:
                return
        else:
            time.sleep(0.5)


def _cleanup_path(raw: str) -> None:
    """Remove a detached helper file or directory safely via pinned ``dir_fd`` and ``safe_rmtree`` (#376)."""
    p = Path(raw)
    name = p.name
    if not name or name in (".", ".."):
        return
    my_uid = os.getuid()
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)

    try:
        parent_fd = os.open(str(p.parent), os.O_RDONLY | o_dir | o_nofollow | o_cloexec)
    except OSError:
        return
    try:
        try:
            st = os.lstat(name, dir_fd=parent_fd)
        except OSError:
            return
        if st.st_uid != my_uid:
            return
        if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
            if name.startswith("bui-audit-"):
                # Unlink known transient helpers via pinned dir_fd then rmdir only when empty so
                # retained audit.pcap and unrelated files survive (#232, #376).
                try:
                    audit_fd = os.open(name, os.O_RDONLY | o_dir | o_nofollow | o_cloexec, dir_fd=parent_fd)
                except OSError:
                    return
                try:
                    ast = os.fstat(audit_fd)
                    if ast.st_uid != my_uid or (ast.st_dev, ast.st_ino) != (st.st_dev, st.st_ino):
                        return
                    for hname in _AUDIT_HELPER_FILENAMES:
                        try:
                            hst = os.lstat(hname, dir_fd=audit_fd)
                        except OSError:
                            continue
                        if hst.st_uid == my_uid and not stat.S_ISDIR(hst.st_mode):
                            try:
                                os.unlink(hname, dir_fd=audit_fd)
                            except OSError:
                                pass
                finally:
                    os.close(audit_fd)
                try:
                    os.rmdir(name, dir_fd=parent_fd)
                except OSError:
                    pass
            else:
                try:
                    safe_rmtree(
                        p,
                        expected_uid=my_uid,
                        expected_dev_ino=(st.st_dev, st.st_ino),
                    )
                except OSError:
                    pass
        else:
            try:
                os.unlink(name, dir_fd=parent_fd)
            except OSError:
                return
            if p.parent.name.startswith("bui-audit-"):
                try:
                    os.rmdir(p.parent)
                except OSError:
                    pass
    finally:
        os.close(parent_fd)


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
    parser.add_argument("--pid-starttime", type=int, default=None)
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
    parser.add_argument("--post-exit-drain-seconds", type=float, default=POST_EXIT_LOG_DRAIN_SECONDS)
    parser.add_argument("--ready-fd", type=int, default=None)
    args = parser.parse_args(argv)

    stop_signals: list[int] = []
    prev_handlers: dict[int, Any] = {}
    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_r, False)
    os.set_blocking(wake_w, False)

    def _on_stop_signal(signum: int, _frame: Any) -> None:
        stop_signals.append(signum)
        with contextlib.suppress(OSError):
            os.write(wake_w, b"\x01")

    for sig in (signal.SIGTERM, signal.SIGHUP):
        try:
            prev_handlers[sig] = signal.signal(sig, _on_stop_signal)
        except (OSError, ValueError):
            pass

    def _should_stop() -> bool:
        return bool(stop_signals)

    started = time.monotonic()
    _signal_ready(args.ready_fd)

    try:
        if args.log_pipe_fd is not None:
            _relay_log_and_wait(
                pid=args.pid,
                watch_pidfd=args.watch_pidfd,
                log_pipe_fd=args.log_pipe_fd,
                log_path=args.log_path,
                max_log_bytes=args.max_log_bytes,
                pid_starttime=args.pid_starttime,
                post_exit_drain_seconds=args.post_exit_drain_seconds,
                should_stop=_should_stop,
                stop_fd=wake_r,
            )
        elif args.watch_pidfd is not None:
            _wait_for_pidfd(args.watch_pidfd, should_stop=_should_stop, stop_fd=wake_r)
        else:
            _wait_for_pid_poll(
                args.pid,
                pid_starttime=args.pid_starttime,
                should_stop=_should_stop,
                stop_fd=wake_r,
            )
    finally:
        for sig, prev in prev_handlers.items():
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass
        for fd in (wake_r, wake_w):
            with contextlib.suppress(OSError):
                os.close(fd)

    if stop_signals and args.log_path:
        sig_num = stop_signals[0]
        try:
            sig_name = signal.Signals(sig_num).name
        except ValueError:
            sig_name = f"signal {sig_num}"
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        append_bounded_log(
            Path(args.log_path),
            f"[bui] [{ts}] Warning: detach_holder received {sig_name}; running early teardown and .git quarantine\n",
            max_bytes=args.max_log_bytes,
        )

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
