"""PID identity verification and ``pidfd`` signaling primitives (stdlib-only)."""

from __future__ import annotations

import errno
import os
import signal
from collections.abc import Callable
from pathlib import Path

_REAL_OS_KILL = os.kill


def read_pid_starttime(pid: int, *, proc_root: Path = Path("/proc")) -> int | None:
    """Read Linux ``/proc/<pid>/stat`` field 22 (``starttime`` in clock ticks)."""
    if pid <= 0:
        return None
    stat_path = proc_root / str(pid) / "stat"
    try:
        stat_text = stat_path.read_text()
    except OSError:
        return None
    rparen = stat_text.rfind(")")
    if rparen == -1:
        return None
    fields = stat_text[rparen + 2 :].split()
    # After comm: fields[0] = state (field 3), so field 22 (starttime) is index 19.
    if len(fields) > 19 and fields[19].isdigit():
        return int(fields[19])
    return None


def is_pid_alive(
    pid: int,
    proc_root: Path = Path("/proc"),
    *,
    expected_starttime: int | None = None,
    strict: bool = False,
) -> bool:
    """Return True if ``pid`` exists, is not a zombie, and matches ``expected_starttime``.

    When ``strict=True``, non-ENOENT/ESRCH ``OSError`` reading ``/proc/<pid>/stat``
    is re-raised instead of returning True so callers can fail closed.
    """
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # Process exists, owned by another user (cannot be ours if starttime expected)
        if expected_starttime is not None:
            return False
        return True

    stat_path = proc_root / str(pid) / "stat"
    try:
        stat_text = stat_path.read_text()
        rparen = stat_text.rfind(")")
        if rparen != -1:
            fields = stat_text[rparen + 2 :].split()
            if fields and fields[0] == "Z":
                return False
            if expected_starttime is not None:
                if len(fields) <= 19 or not fields[19].isdigit():
                    return False
                if int(fields[19]) != expected_starttime:
                    return False
    except (FileNotFoundError, ProcessLookupError):
        return False
    except OSError:
        if strict:
            raise
    return True


def signal_verified_pid(
    pid: int,
    expected_starttime: int | None,
    sig: int,
    *,
    proc_root: Path = Path("/proc"),
    extra_check: Callable[[], bool] | None = None,
    read_starttime_fn: Callable[..., int | None] | None = None,
    kill_fn: Callable[[int, int], None] | None = None,
) -> bool:
    """Signal ``pid`` only after verifying ``starttime`` (using ``pidfd`` on real ``/proc``).

    Returns ``True`` if the signal was delivered, ``False`` if the PID identity
    disappeared/changed or failed ``extra_check`` (never signaling a reused PID).
    Re-raises ``ProcessLookupError`` / ``PermissionError`` from the kernel.
    """
    if pid <= 0 or expected_starttime is None:
        return False
    read_st = read_starttime_fn if read_starttime_fn is not None else read_pid_starttime
    send_kill = kill_fn if kill_fn is not None else os.kill

    actual = read_st(pid, proc_root=proc_root)
    if actual is None or actual != expected_starttime:
        return False
    if extra_check is not None and not extra_check():
        return False

    pidfd_open = getattr(os, "pidfd_open", None)
    pidfd_send = getattr(signal, "pidfd_send_signal", None)
    if (
        proc_root == Path("/proc")
        and send_kill is _REAL_OS_KILL
        and callable(pidfd_open)
        and callable(pidfd_send)
    ):
        pfd: int | None = None
        try:
            pfd = int(pidfd_open(pid, 0))
            if read_st(pid, proc_root=proc_root) != expected_starttime:
                return False
            if extra_check is not None and not extra_check():
                return False
            pidfd_send(pfd, sig)
            return True
        except (ProcessLookupError, PermissionError):
            raise
        except OSError as e:
            if e.errno == errno.ESRCH:
                raise ProcessLookupError(e.errno, e.strerror) from e
            if e.errno == errno.EPERM:
                raise PermissionError(e.errno, e.strerror) from e
            return False
        finally:
            if pfd is not None:
                try:
                    os.close(pfd)
                except OSError:
                    pass

    send_kill(pid, sig)
    return True
