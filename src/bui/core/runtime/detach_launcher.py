"""Host-side spawner for the standalone ``python3 -I`` ``detach_holder.py`` daemon (#274)."""

from __future__ import annotations

import errno
import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

from bui.core.primitives.proc import read_pid_starttime
from bui.core.runtime.launch_log import DEFAULT_MAX_LOG_BYTES

__all__ = [
    "format_terminate_target",
    "parse_terminate_target",
    "spawn_detach_holder",
    "terminate_verified_pid",
]

_REAL_OS_KILL = os.kill


def parse_terminate_target(raw: int | str) -> tuple[int, int | None]:
    """Parse ``<pid>`` or ``<pid>:<starttime>`` for verified helper termination (#191)."""
    token = str(raw).strip()
    if ":" in token:
        pid_s, start_s = token.split(":", 1)
        if not pid_s.isdigit() or not start_s.isdigit():
            raise ValueError(f"Invalid terminate target {raw!r}")
        pid, starttime = int(pid_s), int(start_s)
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


def terminate_verified_pid(
    pid: int,
    expected_starttime: int | None,
    *,
    proc_root: Path = Path("/proc"),
) -> bool:
    """Send ``SIGTERM`` only if ``/proc/<pid>/stat`` starttime matches ``expected_starttime`` (#191, #259)."""
    if pid <= 0 or expected_starttime is None:
        return False
    actual = read_pid_starttime(pid, proc_root=proc_root)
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
            if read_pid_starttime(pid, proc_root=proc_root) != expected_starttime:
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


def _holder_os_pipe() -> tuple[int, int]:
    """Use ``os.pipe`` (respecting tests that patch ``detach_holder.os.pipe`` if already loaded)."""
    loaded_holder = sys.modules.get("bui.core.runtime.detach_holder")
    if loaded_holder is not None:
        return loaded_holder.os.pipe()
    return os.pipe()


def _holder_popen(*args, **kwargs) -> subprocess.Popen[bytes]:
    """Use ``subprocess.Popen`` (respecting tests that patch ``detach_holder.subprocess.Popen``)."""
    loaded_holder = sys.modules.get("bui.core.runtime.detach_holder")
    if loaded_holder is not None:
        return loaded_holder.subprocess.Popen(*args, **kwargs)
    return subprocess.Popen(*args, **kwargs)


def _open_verified_terminate_pidfd(pid: int, expected_starttime: int) -> int | None:
    """Open an inheritable ``pidfd`` for ``pid`` verified against ``expected_starttime``."""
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
    pid_starttime: int | None = None,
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
    """Spawn a detached ``python3 -I`` holder process watching ``pid`` and holding ``hold_fds``.

    Returns the holder ``Popen`` on success, or ``None`` if there is nothing
    to hold, relay, quarantine, terminate, or clean up. The caller remains
    responsible for closing its own copies of ``hold_fds`` and ``log_pipe_fd``
    after this call returns.
    """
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

    eff_pid_starttime = (
        pid_starttime if pid_starttime is not None else read_pid_starttime(pid)
    )
    watch_pidfd: int | None = None
    pidfd_open = getattr(os, "pidfd_open", None)
    if callable(pidfd_open):
        try:
            watch_pidfd = int(pidfd_open(pid, 0))
            if (
                eff_pid_starttime is not None
                and read_pid_starttime(pid) != eff_pid_starttime
            ):
                os.close(watch_pidfd)
                watch_pidfd = None
            else:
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

    holder_script = Path(__file__).resolve().with_name("detach_holder.py")
    cmd = [sys.executable, "-I", str(holder_script), "--pid", str(pid)]
    if eff_pid_starttime is not None:
        cmd.extend(["--pid-starttime", str(eff_pid_starttime)])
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
        ready_r, ready_w = _holder_os_pipe()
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
        proc = _holder_popen(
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
    except BaseException:
        if proc is not None:
            _reap_unready_holder(proc)
        raise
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
