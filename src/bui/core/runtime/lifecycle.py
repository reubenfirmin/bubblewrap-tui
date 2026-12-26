"""Lifecycle control for running sandbox instances (pause, resume, terminate)."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

from bui.core.runtime.inspector import _resolve_instance_cgroup, get_instance_pids
from bui.core.runtime.registry import (
    RunningInstance,
    _is_pid_alive,
    is_valid_scope_unit,
    unregister_running_instance,
)


class RuntimeControlError(Exception):
    """Raised when inspecting or controlling a running sandbox fails."""


def pause_instance(
    instance: RunningInstance,
    *,
    proc_root: Path = Path("/proc"),
) -> str:
    """Freeze all processes in an instance via ``cgroup.freeze`` (or ``SIGSTOP`` fallback)."""
    cg_dir = _resolve_instance_cgroup(instance, proc_root=proc_root)
    if cg_dir is not None:
        freeze_file = cg_dir / "cgroup.freeze"
        if freeze_file.exists():
            try:
                freeze_file.write_text("1\n")
                return "cgroup.freeze"
            except OSError:
                pass

    pids = get_instance_pids(instance, proc_root=proc_root)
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
) -> str:
    """Unfreeze all processes in an instance via ``cgroup.freeze`` (or ``SIGCONT`` fallback)."""
    cg_dir = _resolve_instance_cgroup(instance, proc_root=proc_root)
    if cg_dir is not None:
        freeze_file = cg_dir / "cgroup.freeze"
        if freeze_file.exists():
            try:
                freeze_file.write_text("0\n")
                return "cgroup.freeze"
            except OSError:
                pass

    pids = get_instance_pids(instance, proc_root=proc_root)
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
    timeout: float = 2.0,
) -> None:
    """Terminate an entire sandbox process tree and remove its runtime record."""
    # Unfreeze first if paused so SIGTERM can be delivered cleanly
    if instance.cgroup_path:
        freeze_file = Path(instance.cgroup_path) / "cgroup.freeze"
        if freeze_file.exists():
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

    # Verify / fallback: signal any remaining processes directly (track all
    # discovered PIDs so orphaned children are still killed if root_pid exits first).
    remaining = get_instance_pids(instance, proc_root=proc_root)
    if remaining:
        tracked_pids = set(remaining)
        for pid in reversed(remaining):
            try:
                os.kill(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            tracked_pids.update(get_instance_pids(instance, proc_root=proc_root))
            still_alive = [
                pid for pid in sorted(tracked_pids)
                if _is_pid_alive(pid, proc_root=proc_root)
            ]
            if not still_alive:
                break
            time.sleep(0.05)

        tracked_pids.update(get_instance_pids(instance, proc_root=proc_root))
        survivors = [
            pid for pid in sorted(tracked_pids)
            if _is_pid_alive(pid, proc_root=proc_root)
        ]
        if survivors:
            # Try cgroup.kill (Linux 5.14+) if available
            if instance.cgroup_path:
                cg_kill = Path(instance.cgroup_path) / "cgroup.kill"
                if cg_kill.exists():
                    try:
                        cg_kill.write_text("1\n")
                    except OSError:
                        pass
            for pid in reversed(survivors):
                try:
                    os.kill(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass

    unregister_running_instance(instance.instance_id, running_dir=running_dir)


def kill_pid_in_instance(
    instance: RunningInstance,
    target_pid: int,
    *,
    sig: int = signal.SIGTERM,
    proc_root: Path = Path("/proc"),
) -> None:
    """Send a signal to a single host PID verified to belong to ``instance``."""
    pids = get_instance_pids(instance, proc_root=proc_root)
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
