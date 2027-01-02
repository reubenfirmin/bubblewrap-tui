"""Lifecycle control for running sandbox instances (pause, resume, terminate)."""

from __future__ import annotations

import errno
import os
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from bui.core.primitives.proc import (
    signal_verified_pid as _primitives_signal_verified_pid,
)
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


from bui.core.model.errors import BuiError


class RuntimeControlError(BuiError):
    """Raised when inspecting or controlling a running sandbox fails."""


_UNSET_SENTINEL = object()


def signal_verified_pid(
    pid: int,
    expected_starttime: int | None,
    sig: int,
    *,
    proc_root: Path = Path("/proc"),
    extra_check: Callable[[], bool] | None = None,
) -> bool:
    """Signal ``pid`` only after verifying ``starttime`` (using ``pidfd`` on real ``/proc``) (#259)."""
    return _primitives_signal_verified_pid(
        pid,
        expected_starttime,
        sig,
        proc_root=proc_root,
        extra_check=extra_check,
        read_starttime_fn=read_pid_starttime,
        kill_fn=os.kill,
    )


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
) -> dict[str, Any] | None:
    try:
        from bui.core.net.port_forwarder import PortForwardError, suspend_instance_forwarder

        resp = suspend_instance_forwarder(instance_id, paused=paused, running_dir=running_dir)
    except (PortForwardError, OSError) as exc:
        action = "pause" if paused else "resume"
        print(
            f"Warning: Failed to {action} live port forwarder for '{instance_id}': {exc}",
            file=sys.stderr,
        )
        return None
    if isinstance(resp, dict) and resp.get("incomplete"):
        action = "pause" if paused else "resume"
        errs = [
            f"{f.get('host_label', f.get('host_port'))}: {f.get('rebind_error') or f.get('drain_error')}"
            for f in (resp.get("forwards") or [])
            if isinstance(f, dict) and (f.get("rebind_error") or f.get("drain_error"))
        ]
        detail = f" ({'; '.join(errs)})" if errs else ""
        print(
            f"Warning: Live port forwarder {action} for '{instance_id}' completed partially{detail}",
            file=sys.stderr,
        )
    return resp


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

    def _select_sigstop_targets(cur_pids: list[int]) -> list[int]:
        if not (instance.net_control_socket and not has_delegated_payload):
            return cur_pids
        from bui.core.runtime.inspector import (
            classify_inner_sandbox_pids,
            is_infra_proc,
            read_netns_link,
        )

        host_netns = read_netns_link(proc_root / "self")
        proc_infos = [
            info for pid in cur_pids
            if (info := read_process_info(pid, proc_root=proc_root)) is not None
        ]
        inner_pid_set = classify_inner_sandbox_pids(
            proc_infos, proc_root=proc_root, host_netns=host_netns
        )
        inner_pids = [info.pid for info in proc_infos if info.pid in inner_pid_set]
        non_infra_pids = [
            info.pid for info in proc_infos
            if not is_infra_proc(info, proc_root=proc_root, host_netns=host_netns, inner_pids=inner_pid_set)
        ]
        if inner_pids:
            return inner_pids
        if non_infra_pids:
            return non_infra_pids
        raise RuntimeControlError(
            f"Cannot pause instance '{instance.instance_id}' without freezing its network "
            "controller (no delegated payload cgroup or inner sandbox PIDs found)"
        )

    pids = get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    if not pids:
        raise RuntimeControlError(f"No live processes found for instance '{instance.instance_id}'")

    # Fixed-point SIGSTOP convergence loop: repeatedly enumerate live target PIDs and
    # signal any newly forked or still-running children until ALL live targets are
    # confirmed in T/t state (or fail closed with RuntimeControlError on timeout, #375).
    deadline = time.monotonic() + max(0.05, float(timeout))
    signaled_map: dict[int, int | None] = {}
    converged = False

    while True:
        cur_all_pids = get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root)
        if not cur_all_pids:
            break
        target_pids = _select_sigstop_targets(cur_all_pids)
        target_set = set(target_pids)
        unstopped_seen = False

        for pid in target_pids:
            info = read_process_info(pid, proc_root=proc_root)
            start = read_pid_starttime(pid, proc_root=proc_root)
            already_stopped = info is not None and info.state in ("T", "t")
            if already_stopped and signaled_map.get(pid, _UNSET_SENTINEL) == start:
                continue

            if not already_stopped:
                unstopped_seen = True
            member_check = lambda p=pid: p in get_instance_pids(
                instance, proc_root=proc_root, cgroup_root=cgroup_root
            )
            try:
                if start is not None:
                    if signal_verified_pid(
                        pid,
                        start,
                        signal.SIGSTOP,
                        proc_root=proc_root,
                        extra_check=member_check,
                    ):
                        signaled_map[pid] = start
                elif proc_root != Path("/proc") and member_check():
                    os.kill(pid, signal.SIGSTOP)
                    signaled_map[pid] = start
            except (ProcessLookupError, PermissionError):
                pass

        # Prune exited/recycled PIDs and check whether a fresh re-scan confirms
        # every live target PID is stopped (zero newly forked unstopped children).
        if signaled_map and not unstopped_seen:
            verify_all = get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root)
            verify_targets = _select_sigstop_targets(verify_all) if verify_all else []
            if verify_targets and set(verify_targets) <= target_set:
                all_verify_stopped = True
                for vpid in verify_targets:
                    vinfo = read_process_info(vpid, proc_root=proc_root)
                    if vinfo is not None and vinfo.state not in ("T", "t"):
                        all_verify_stopped = False
                        break
                if all_verify_stopped:
                    converged = True
                    break

        if time.monotonic() >= deadline:
            break
        time.sleep(0.02)

    signaled = list(signaled_map.items())
    if not signaled:
        raise RuntimeControlError(
            f"Failed to pause any process for instance '{instance.instance_id}'"
        )

    if not converged:
        rem = max(0.0, deadline - time.monotonic())
        stopped_ok = _wait_for_pids_stopped(
            signaled, want_stopped=True, proc_root=proc_root, timeout=rem
        )
        final_all = get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root)
        final_targets = _select_sigstop_targets(final_all) if final_all else []
        any_new_or_running = False
        for fpid in final_targets:
            finfo = read_process_info(fpid, proc_root=proc_root)
            if finfo is not None and finfo.state not in ("T", "t"):
                any_new_or_running = True
                break
        if not stopped_ok or any_new_or_running:
            raise RuntimeControlError(
                f"Timed out waiting for all processes of '{instance.instance_id}' to stop via SIGSTOP "
                "(one or more processes remained running or forked during pause)"
            )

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
                if expected_start is not None:
                    if signal_verified_pid(pid, expected_start, signal.SIGCONT, proc_root=proc_root):
                        signaled.append((pid, expected_start))
                elif proc_root != Path("/proc"):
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
                member_check = lambda p=pid: p in get_instance_pids(
                    instance, proc_root=proc_root, cgroup_root=cgroup_root
                )
                try:
                    if start is not None:
                        if signal_verified_pid(
                            pid,
                            start,
                            signal.SIGCONT,
                            proc_root=proc_root,
                            extra_check=member_check,
                        ):
                            signaled_count += 1
                    elif proc_root != Path("/proc") and member_check():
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
            st = tracked[pid]
            member_check = lambda p=pid: p in get_instance_pids(
                instance, proc_root=proc_root, cgroup_root=cgroup_root
            )
            if _is_tracked_pid_alive(pid, st, proc_root=proc_root):
                try:
                    if st is not None:
                        signal_verified_pid(
                            pid,
                            st,
                            signal.SIGTERM,
                            proc_root=proc_root,
                            extra_check=member_check,
                        )
                    elif proc_root != Path("/proc") and member_check():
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
                st = tracked[pid]
                member_check = lambda p=pid: p in get_instance_pids(
                    instance, proc_root=proc_root, cgroup_root=cgroup_root
                )
                if _is_tracked_pid_alive(pid, st, proc_root=proc_root):
                    try:
                        if st is not None:
                            signal_verified_pid(
                                pid,
                                st,
                                signal.SIGKILL,
                                proc_root=proc_root,
                                extra_check=member_check,
                            )
                        elif proc_root != Path("/proc") and member_check():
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
                    # Re-enumerate on every pass to catch & SIGKILL newly forked children (#314 / M-11).
                    for new_pid in get_instance_pids(
                        instance, proc_root=proc_root, cgroup_root=cgroup_root
                    ):
                        if new_pid not in tracked:
                            new_st = read_pid_starttime(new_pid, proc_root=proc_root)
                            tracked[new_pid] = new_st
                            if new_st is not None and _is_tracked_pid_alive(
                                new_pid, new_st, proc_root=proc_root
                            ):
                                member_check = lambda p=new_pid: p in get_instance_pids(
                                    instance, proc_root=proc_root, cgroup_root=cgroup_root
                                )
                                try:
                                    signal_verified_pid(
                                        new_pid,
                                        new_st,
                                        signal.SIGKILL,
                                        proc_root=proc_root,
                                        extra_check=member_check,
                                    )
                                except ProcessLookupError:
                                    pass
                                except PermissionError:
                                    failed_kill_pids.append(new_pid)
                    still_alive = [
                        pid for pid, st in sorted(tracked.items())
                        if _is_tracked_pid_alive(pid, st, proc_root=proc_root)
                    ]
                    if not still_alive:
                        break
                    time.sleep(0.02)

                if failed_kill_pids:
                    raise RuntimeControlError(
                        f"Failed to terminate instance '{instance.instance_id}'; "
                        f"permission denied killing PIDs: {sorted(set(failed_kill_pids))}"
                    )

                for new_pid in get_instance_pids(
                    instance, proc_root=proc_root, cgroup_root=cgroup_root
                ):
                    if new_pid not in tracked:
                        tracked[new_pid] = read_pid_starttime(new_pid, proc_root=proc_root)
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
    """Send a signal to a single host PID verified via pidfd+starttime to belong to ``instance`` (#259)."""
    pids = get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    if target_pid not in pids:
        raise RuntimeControlError(
            f"PID {target_pid} does not belong to instance '{instance.instance_id}'"
        )
    expected_start = read_pid_starttime(target_pid, proc_root=proc_root)
    if expected_start is None and proc_root == Path("/proc"):
        raise RuntimeControlError(f"PID {target_pid} already exited")
    try:
        if expected_start is not None:
            sent = signal_verified_pid(
                target_pid,
                expected_start,
                sig,
                proc_root=proc_root,
                extra_check=lambda: target_pid
                in get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root),
            )
            if not sent:
                raise RuntimeControlError(
                    f"PID {target_pid} exited or no longer belongs to instance '{instance.instance_id}'"
                )
        else:
            os.kill(target_pid, sig)
    except ProcessLookupError as e:
        raise RuntimeControlError(f"PID {target_pid} already exited") from e
    except PermissionError as e:
        raise RuntimeControlError(f"Permission denied signaling PID {target_pid}") from e
