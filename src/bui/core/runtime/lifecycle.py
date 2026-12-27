"""Lifecycle control for running sandbox instances (pause, resume, terminate)."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

from bui.core.runtime.inspector import (
    _resolve_freeze_cgroup,
    _resolve_instance_cgroup,
    get_instance_pids,
)
from bui.core.runtime.registry import (
    RunningInstance,
    _is_pid_alive,
    is_valid_scope_unit,
    read_pid_starttime,
    unregister_running_instance,
)


class RuntimeControlError(Exception):
    """Raised when inspecting or controlling a running sandbox fails."""


def _is_tracked_pid_alive(
    pid: int,
    expected_starttime: int | None,
    *,
    proc_root: Path = Path("/proc"),
) -> bool:
    """Return True only if ``pid`` is still alive AND matches its recorded ``starttime`` (#191)."""
    if expected_starttime is not None:
        cur_st = read_pid_starttime(pid, proc_root=proc_root)
        if cur_st is None or cur_st != expected_starttime:
            return False
    return _is_pid_alive(pid, proc_root=proc_root)


def pause_instance(
    instance: RunningInstance,
    *,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> str:
    """Freeze sandbox processes via ``cgroup.freeze`` (preferring delegated ``payload`` child cgroup)."""
    cg_dir = _resolve_instance_cgroup(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    if cg_dir is not None:
        freeze_cg = _resolve_freeze_cgroup(cg_dir)
        freeze_file = freeze_cg / "cgroup.freeze"
        if not freeze_file.is_symlink() and freeze_file.exists():
            try:
                freeze_file.write_text("1\n")
                return "cgroup.freeze"
            except OSError:
                pass

    pids = get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    if not pids:
        raise RuntimeControlError(f"No live processes found for instance '{instance.instance_id}'")
    for pid in pids:
        try:
            os.kill(pid, signal.SIGSTOP)
        except (ProcessLookupError, PermissionError):
            pass
    return "sigstop"


def resume_instance(
    instance: RunningInstance,
    *,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> str:
    """Unfreeze sandbox processes via ``cgroup.freeze`` (or ``SIGCONT`` fallback)."""
    cg_dir = _resolve_instance_cgroup(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    if cg_dir is not None:
        unfroze = False
        for candidate in dict.fromkeys((_resolve_freeze_cgroup(cg_dir), cg_dir)):
            freeze_file = candidate / "cgroup.freeze"
            if not freeze_file.is_symlink() and freeze_file.exists():
                try:
                    freeze_file.write_text("0\n")
                    unfroze = True
                except OSError:
                    pass
        if unfroze:
            return "cgroup.freeze"

    pids = get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    if not pids:
        raise RuntimeControlError(f"No live processes found for instance '{instance.instance_id}'")
    for pid in pids:
        try:
            os.kill(pid, signal.SIGCONT)
        except (ProcessLookupError, PermissionError):
            pass
    return "sigcont"


def kill_instance(
    instance: RunningInstance,
    *,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    timeout: float = 2.0,
) -> None:
    """Terminate an entire sandbox process tree and remove its runtime record only after exit."""
    # Unfreeze first if paused (checking validated cgroup strictly beneath cgroup_root) (#203)
    cg_dir = _resolve_instance_cgroup(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    if cg_dir is not None:
        for candidate in dict.fromkeys((_resolve_freeze_cgroup(cg_dir), cg_dir)):
            freeze_file = candidate / "cgroup.freeze"
            if not freeze_file.is_symlink() and freeze_file.exists():
                try:
                    if freeze_file.read_text().strip() == "1":
                        freeze_file.write_text("0\n")
                except OSError:
                    pass

    # Primary: ask systemd --user to stop the transient scope (only after strict unit validation)
    if instance.systemd_unit:
        if not is_valid_scope_unit(instance.systemd_unit):
            raise RuntimeControlError(f"Refusing to stop invalid systemd unit: {instance.systemd_unit!r}")
        systemctl = shutil.which("systemctl")
        if systemctl:
            try:
                subprocess.run(
                    [systemctl, "--user", "stop", instance.systemd_unit],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
            except (OSError, subprocess.SubprocessError):
                pass

    # Verify / fallback: signal remaining processes while tracking (pid -> starttime)
    # so PID reuse can never target an unrelated host process (#191).
    remaining = get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    if remaining:
        tracked: dict[int, int | None] = {
            pid: read_pid_starttime(pid, proc_root=proc_root) for pid in remaining
        }
        for pid in reversed(remaining):
            if _is_tracked_pid_alive(pid, tracked[pid], proc_root=proc_root):
                try:
                    os.kill(pid, signal.SIGTERM)
                except (ProcessLookupError, PermissionError):
                    pass

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for pid in get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root):
                if pid not in tracked:
                    tracked[pid] = read_pid_starttime(pid, proc_root=proc_root)
            still_alive = [
                pid for pid, st in sorted(tracked.items())
                if _is_tracked_pid_alive(pid, st, proc_root=proc_root)
            ]
            if not still_alive:
                break
            time.sleep(0.05)

        for pid in get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root):
            if pid not in tracked:
                tracked[pid] = read_pid_starttime(pid, proc_root=proc_root)
        survivors = [
            pid for pid, st in sorted(tracked.items())
            if _is_tracked_pid_alive(pid, st, proc_root=proc_root)
        ]
        if survivors:
            # Try cgroup.kill (Linux 5.14+) if available on validated cgroup dir
            if cg_dir is not None:
                cg_kill = cg_dir / "cgroup.kill"
                if not cg_kill.is_symlink() and cg_kill.exists():
                    try:
                        cg_kill.write_text("1\n")
                    except OSError:
                        pass
            failed_kill_pids: list[int] = []
            for pid in reversed(survivors):
                if _is_tracked_pid_alive(pid, tracked[pid], proc_root=proc_root):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except PermissionError:
                        failed_kill_pids.append(pid)

            if failed_kill_pids:
                raise RuntimeControlError(
                    f"Failed to terminate instance '{instance.instance_id}'; "
                    f"permission denied killing PIDs: {sorted(failed_kill_pids)}"
                )

            if proc_root == Path("/proc"):
                kill_deadline = time.monotonic() + min(0.5, max(0.1, timeout))
                while time.monotonic() < kill_deadline:
                    still_alive = [
                        pid for pid, st in sorted(tracked.items())
                        if _is_tracked_pid_alive(pid, st, proc_root=proc_root)
                    ]
                    if not still_alive:
                        break
                    time.sleep(0.02)

                final_survivors = [
                    pid for pid, st in sorted(tracked.items())
                    if _is_tracked_pid_alive(pid, st, proc_root=proc_root)
                ]
                if final_survivors:
                    raise RuntimeControlError(
                        f"Failed to terminate instance '{instance.instance_id}'; "
                        f"PIDs still alive: {final_survivors}"
                    )

    unregister_running_instance(instance.instance_id, running_dir=running_dir)


def kill_pid_in_instance(
    instance: RunningInstance,
    target_pid: int,
    *,
    sig: int = signal.SIGTERM,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> None:
    """Send a signal to a single host PID verified to belong to ``instance``."""
    pids = get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    if target_pid not in pids:
        raise RuntimeControlError(
            f"PID {target_pid} does not belong to instance '{instance.instance_id}'"
        )
    try:
        os.kill(target_pid, sig)
    except ProcessLookupError as e:
        raise RuntimeControlError(f"PID {target_pid} already exited") from e
    except PermissionError as e:
        raise RuntimeControlError(f"Permission denied signaling PID {target_pid}") from e
