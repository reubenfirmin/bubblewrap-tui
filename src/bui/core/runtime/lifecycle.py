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


def _wait_for_cgroup_frozen(
    cgroup_dir: Path,
    *,
    want_frozen: bool,
    timeout: float = 1.0,
) -> bool | None:
    """Poll ``cgroup.events`` until ``frozen`` matches ``want_frozen``.

    Returns ``True`` if confirmed, ``False`` if ``cgroup.events`` exists and
    still reports the wrong state at ``timeout``, or ``None`` if
    ``cgroup.events`` is not present.
    """
    events_file = cgroup_dir / "cgroup.events"
    if not events_file.exists() or events_file.is_symlink():
        return None
    target = "1" if want_frozen else "0"
    deadline = time.monotonic() + timeout
    while True:
        try:
            for line in events_file.read_text().splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0] == "frozen" and parts[1] == target:
                    return True
        except OSError:
            return False
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)


def _persist_pause_state(
    instance: RunningInstance,
    *,
    running_dir: Path | None = None,
) -> None:
    """Persist ``paused_mode`` / ``paused_pids`` if the instance record already exists on disk (#192)."""
    from bui.core.runtime.registry import (
        _candidate_running_dirs,
        get_running_dir,
        update_running_instance,
    )

    dirs: list[Path] = []
    seen: set[Path] = set()
    try:
        d = get_running_dir(running_dir)
        dirs.append(d)
        seen.add(d)
    except OSError:
        pass
    for c in _candidate_running_dirs(running_dir):
        if c not in seen:
            seen.add(c)
            dirs.append(c)

    for rdir in dirs:
        target = rdir / f"{instance.instance_id}.json"
        if target.is_file():
            try:
                update_running_instance(instance, running_dir=rdir)
            except OSError:
                pass
            return


def _wait_for_pids_stopped(
    targets: list[tuple[int, int | None]],
    *,
    want_stopped: bool,
    proc_root: Path = Path("/proc"),
    timeout: float = 1.0,
) -> bool:
    """Poll tracked PIDs until all live matching targets reach stopped/running state."""
    from bui.core.runtime.inspector import read_process_info

    deadline = time.monotonic() + timeout
    while True:
        all_ok = True
        for pid, expected_start in targets:
            if not _is_tracked_pid_alive(pid, expected_start, proc_root=proc_root):
                continue
            info = read_process_info(pid, proc_root=proc_root)
            if info is None:
                continue
            is_stopped = info.state in ("T", "t")
            if is_stopped != want_stopped:
                all_ok = False
                break
        if all_ok:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)


def _suspend_forwarder_best_effort(
    instance_id: str,
    *,
    paused: bool,
    running_dir: Path | None = None,
) -> None:
    try:
        from bui.core.net.port_forwarder import PortForwardError, suspend_instance_forwarder

        suspend_instance_forwarder(instance_id, paused=paused, running_dir=running_dir)
    except (PortForwardError, OSError):
        pass


def pause_instance(
    instance: RunningInstance,
    *,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    timeout: float = 1.0,
) -> str:
    """Freeze sandbox processes via ``cgroup.freeze`` (preferring delegated ``payload`` child cgroup).

    When ``net_control_socket`` is active and no populated ``payload`` child
    cgroup exists, signals non-controller sandbox PIDs via ``SIGSTOP`` instead
    of freezing the root cgroup so ``control_server.py`` stays responsive for
    live network cut (#192). Persists ``paused_mode`` and ``paused_pids`` so
    subsequent ``resume_instance()`` calls reliably unfreeze/``SIGCONT``.
    """
    from bui.core.runtime.inspector import read_process_info

    cg_dir = _resolve_instance_cgroup(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    has_delegated_payload = False
    if cg_dir is not None:
        freeze_cg = _resolve_freeze_cgroup(cg_dir)
        has_delegated_payload = freeze_cg != cg_dir
        should_try_cgroup = has_delegated_payload or not instance.net_control_socket
        freeze_file = freeze_cg / "cgroup.freeze"
        if should_try_cgroup and not freeze_file.is_symlink() and freeze_file.exists():
            try:
                freeze_file.write_text("1\n")
                confirmed = _wait_for_cgroup_frozen(freeze_cg, want_frozen=True, timeout=timeout)
                if confirmed is False:
                    raise RuntimeControlError(
                        f"Timed out waiting for cgroup.freeze confirmation on '{instance.instance_id}'"
                    )
                instance.paused_mode = "cgroup.freeze"
                instance.paused_pids = []
                _persist_pause_state(instance, running_dir=running_dir)
                _suspend_forwarder_best_effort(
                    instance.instance_id, paused=True, running_dir=running_dir
                )
                return "cgroup.freeze"
            except OSError:
                pass

    pids = get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    if not pids:
        raise RuntimeControlError(f"No live processes found for instance '{instance.instance_id}'")

    # When a live net controller exists without a delegated payload cgroup,
    # target only inner-PID-namespace (or non-controller) processes so control_server stays live.
    target_pids = pids
    if instance.net_control_socket and not has_delegated_payload:
        inner_pids: list[int] = []
        non_controller_pids: list[int] = []
        for pid in pids:
            info = read_process_info(pid, proc_root=proc_root)
            if info is None:
                continue
            if info.in_inner_pidns:
                inner_pids.append(pid)
            cmdline_str = info.cmdline or ""
            if "control_server.py" not in cmdline_str and info.name != "pasta":
                non_controller_pids.append(pid)
        if inner_pids:
            target_pids = inner_pids
        elif non_controller_pids:
            target_pids = non_controller_pids
        else:
            raise RuntimeControlError(
                f"Cannot pause instance '{instance.instance_id}' without freezing its network "
                "controller (no delegated payload cgroup or inner sandbox PIDs found)"
            )

    signaled: list[tuple[int, int | None]] = []
    for pid in target_pids:
        start = read_pid_starttime(pid, proc_root=proc_root)
        try:
            os.kill(pid, signal.SIGSTOP)
            signaled.append((pid, start))
        except (ProcessLookupError, PermissionError):
            pass
    if not signaled:
        raise RuntimeControlError(
            f"Failed to pause any process for instance '{instance.instance_id}'"
        )
    _wait_for_pids_stopped(signaled, want_stopped=True, proc_root=proc_root, timeout=min(timeout, 0.5))
    instance.paused_mode = "sigstop"
    instance.paused_pids = [{"pid": p, "starttime": s} for p, s in signaled]
    _persist_pause_state(instance, running_dir=running_dir)
    _suspend_forwarder_best_effort(instance.instance_id, paused=True, running_dir=running_dir)
    return "sigstop"


def resume_instance(
    instance: RunningInstance,
    *,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    timeout: float = 1.0,
) -> str:
    """Unfreeze sandbox processes via ``cgroup.freeze`` and/or ``SIGCONT`` (verified, #192)."""
    from bui.core.runtime.inspector import _is_cgroup_frozen, read_process_info

    cg_dir = _resolve_instance_cgroup(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    pids = get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root)

    # Identify any processes stopped via SIGSTOP (from persisted state or live proc state T/t)
    stopped_targets: list[tuple[int, int | None]] = []
    seen_pids: set[int] = set()
    if instance.paused_mode == "sigstop":
        for entry in instance.paused_pids:
            pid = int(entry["pid"])  # type: ignore[arg-type]
            st = entry.get("starttime")
            if _is_tracked_pid_alive(pid, st, proc_root=proc_root):
                stopped_targets.append((pid, st))
                seen_pids.add(pid)
    for pid in pids:
        if pid in seen_pids:
            continue
        info = read_process_info(pid, proc_root=proc_root)
        if info is not None and info.state in ("T", "t"):
            stopped_targets.append((pid, read_pid_starttime(pid, proc_root=proc_root)))
            seen_pids.add(pid)

    # Determine whether any candidate cgroup is actually frozen
    frozen_cgroups: list[Path] = []
    all_cgroups: list[Path] = []
    if cg_dir is not None:
        for candidate in dict.fromkeys((_resolve_freeze_cgroup(cg_dir), cg_dir)):
            freeze_file = candidate / "cgroup.freeze"
            if not freeze_file.is_symlink() and freeze_file.exists():
                all_cgroups.append(candidate)
                if _is_cgroup_frozen(candidate) is True:
                    frozen_cgroups.append(candidate)

    unfroze_cg = False
    for candidate in frozen_cgroups:
        freeze_file = candidate / "cgroup.freeze"
        try:
            freeze_file.write_text("0\n")
            confirmed = _wait_for_cgroup_frozen(candidate, want_frozen=False, timeout=timeout)
            if confirmed is False:
                raise RuntimeControlError(
                    f"Timed out waiting for cgroup unfreeze on '{instance.instance_id}'"
                )
            unfroze_cg = True
        except OSError:
            pass

    resumed_sig = False
    if stopped_targets:
        signaled: list[tuple[int, int | None]] = []
        failed_targets: list[tuple[int, int | None, str]] = []
        for pid, expected_start in stopped_targets:
            if not _is_tracked_pid_alive(pid, expected_start, proc_root=proc_root):
                continue
            try:
                os.kill(pid, signal.SIGCONT)
                signaled.append((pid, expected_start))
            except ProcessLookupError:
                continue
            except OSError as e:
                failed_targets.append((pid, expected_start, str(e)))

        still_stopped: list[tuple[int, int | None]] = []
        if signaled:
            if not _wait_for_pids_stopped(
                signaled, want_stopped=False, proc_root=proc_root, timeout=timeout
            ):
                for pid, expected_start in signaled:
                    if not _is_tracked_pid_alive(pid, expected_start, proc_root=proc_root):
                        continue
                    info = read_process_info(pid, proc_root=proc_root)
                    if info is not None and info.state in ("T", "t"):
                        still_stopped.append((pid, expected_start))

        unresolved: list[tuple[int, int | None]] = [
            (pid, expected_start) for pid, expected_start, _ in failed_targets
        ] + still_stopped
        if unresolved:
            instance.paused_mode = instance.paused_mode or "sigstop"
            instance.paused_pids = [
                {"pid": p, **({"starttime": s} if s is not None else {})}
                for p, s in unresolved
            ]
            _persist_pause_state(instance, running_dir=running_dir)
            detail_parts = [f"{p}: {err}" for p, _s, err in failed_targets]
            detail_parts.extend(f"{p}: still stopped" for p, _s in still_stopped)
            raise RuntimeControlError(
                f"Failed to resume all stopped processes for '{instance.instance_id}': "
                f"{'; '.join(detail_parts)}"
            )
        if signaled:
            resumed_sig = True

    # Fallback when neither frozen cgroup nor stopped PIDs were detected (e.g. already thawed)
    if not unfroze_cg and not resumed_sig:
        for candidate in all_cgroups:
            freeze_file = candidate / "cgroup.freeze"
            try:
                freeze_file.write_text("0\n")
                confirmed = _wait_for_cgroup_frozen(candidate, want_frozen=False, timeout=timeout)
                if confirmed is False:
                    raise RuntimeControlError(
                        f"Timed out waiting for cgroup unfreeze on '{instance.instance_id}'"
                    )
                unfroze_cg = True
            except OSError:
                pass
        if not unfroze_cg:
            if not pids:
                raise RuntimeControlError(
                    f"No live processes found for instance '{instance.instance_id}'"
                )
            signaled_count = 0
            fallback_errors: list[tuple[int, int | None, str]] = []
            for pid in pids:
                start = read_pid_starttime(pid, proc_root=proc_root)
                try:
                    os.kill(pid, signal.SIGCONT)
                    signaled_count += 1
                except ProcessLookupError:
                    continue
                except OSError as e:
                    fallback_errors.append((pid, start, str(e)))
            if fallback_errors:
                instance.paused_mode = instance.paused_mode or "sigstop"
                instance.paused_pids = [
                    {"pid": p, **({"starttime": s} if s is not None else {})}
                    for p, s, _ in fallback_errors
                ]
                _persist_pause_state(instance, running_dir=running_dir)
                raise RuntimeControlError(
                    f"Failed to resume all processes for '{instance.instance_id}': "
                    f"{'; '.join(f'{p}: {err}' for p, _s, err in fallback_errors)}"
                )
            if signaled_count == 0:
                raise RuntimeControlError(
                    f"Failed to resume any process for instance '{instance.instance_id}'"
                )
            resumed_sig = True

    instance.paused_mode = None
    instance.paused_pids = []
    _persist_pause_state(instance, running_dir=running_dir)
    _suspend_forwarder_best_effort(instance.instance_id, paused=False, running_dir=running_dir)
    if resumed_sig and not unfroze_cg:
        return "sigcont"
    return "cgroup.freeze"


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
