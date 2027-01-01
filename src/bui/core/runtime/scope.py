"""Transient systemd user scope wrapping and ``bwrap --info-fd`` fallback."""

from __future__ import annotations

import json
import os
import re
import resource
import select
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from bui.core.detection import RuntimeDirError, get_runtime_dir

_UNIT_SAFE_RE = re.compile(r"[^a-zA-Z0-9_-]+")
_ALLOWED_RESOURCE_LIMIT_PROPS: frozenset[str] = frozenset({"TasksMax", "MemoryMax", "CPUQuota"})


def _is_valid_scope_unit_local(unit_name: str | None) -> bool:
    from bui.core.runtime.registry import is_valid_scope_unit

    return is_valid_scope_unit(unit_name)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def find_systemd_run() -> str | None:
    """Return path to ``systemd-run`` binary, or None if not installed."""
    return shutil.which("systemd-run")


def has_systemd_user_session() -> bool:
    """Return True if a usable systemd user session is available for ``--scope``."""
    if os.environ.get("BUI_DISABLE_SYSTEMD") == "1":
        return False

    if find_systemd_run() is None:
        return False

    # Fast check: systemd --user creates $XDG_RUNTIME_DIR/systemd/private
    try:
        runtime_dir = get_runtime_dir()
    except RuntimeDirError:
        return False

    if not (runtime_dir / "systemd" / "private").exists():
        return False

    # Verify the user bus / manager is actually responsive (fails inside some sandboxes)
    systemctl = shutil.which("systemctl")
    if systemctl is None:
        return False

    try:
        res = subprocess.run(
            [systemctl, "--user", "show-environment"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def make_scope_unit_name(compartment: str | None, instance_id: str) -> str:
    """Build a valid systemd transient scope unit name."""
    raw_label = compartment or "adhoc"
    safe_label = _UNIT_SAFE_RE.sub("-", raw_label).strip("-") or "adhoc"
    safe_id = _UNIT_SAFE_RE.sub("", instance_id)[:16] or "0"
    # Keep unit name comfortably short
    safe_label = safe_label[:40]
    return f"bui-{safe_label}-{safe_id}.scope"


def wrap_with_systemd_scope(
    cmd: list[str],
    unit_name: str,
    *,
    description: str | None = None,
    systemd_run_bin: str | None = None,
    resource_limits: dict[str, str] | None = None,
    delegate: bool = False,
) -> list[str]:
    """Wrap a command in ``systemd-run --user --scope`` with optional cgroup limits."""
    if not _is_valid_scope_unit_local(unit_name):
        raise ValueError(f"Invalid systemd scope unit name: {unit_name!r}")

    desc = description or f"bui sandbox ({unit_name})"
    if not isinstance(desc, str) or _has_control_chars(desc):
        raise ValueError(f"Invalid systemd scope description: {desc!r}")

    validated_limits: list[tuple[str, str]] = []
    for prop, value in (resource_limits or {}).items():
        if prop not in _ALLOWED_RESOURCE_LIMIT_PROPS:
            raise ValueError(
                f"Disallowed systemd resource limit property {prop!r} "
                f"(allowed: {sorted(_ALLOWED_RESOURCE_LIMIT_PROPS)})"
            )
        if value:
            if not isinstance(value, str) or _has_control_chars(value):
                raise ValueError(f"Invalid systemd resource limit value for {prop}: {value!r}")
            validated_limits.append((prop, value))

    binary = systemd_run_bin or find_systemd_run()
    if not binary:
        return cmd

    args = [
        binary,
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        f"--unit={unit_name}",
        f"--description={desc}",
    ]
    if delegate:
        args.extend(["-p", "Delegate=yes"])
    for prop, value in validated_limits:
        args.extend(["-p", f"{prop}={value}"])
    args.append("--")
    args.extend(cmd)
    return args


def find_scope_cgroup_path(
    unit_name: str | None,
    *,
    pid: int | None = None,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    proc_root: Path = Path("/proc"),
) -> Path | None:
    """Resolve the cgroup v2 directory for a running scope unit or PID."""
    if unit_name is not None and not _is_valid_scope_unit_local(unit_name):
        return None
    # 1. Most exact & fastest: inspect /proc/<pid>/cgroup directly
    if pid is not None:
        cgroup_file = proc_root / str(pid) / "cgroup"
        try:
            for line in cgroup_file.read_text().splitlines():
                # cgroup v2 unified hierarchy line: "0::/user.slice/.../bui-foo.scope"
                if line.startswith("0::"):
                    rel = line[3:].lstrip("/")
                    if rel:
                        candidate = cgroup_root / rel
                        if unit_name is None or candidate.name == unit_name:
                            if candidate.exists():
                                return candidate
        except OSError:
            pass

    # 2. Fallback: search user's systemd cgroup subtree for the scope directory
    if unit_name:
        uid = os.getuid()
        user_service_dir = cgroup_root / "user.slice" / f"user-{uid}.slice" / f"user@{uid}.service"
        if user_service_dir.exists():
            try:
                for match in user_service_dir.rglob(unit_name):
                    if match.is_dir():
                        return match
            except OSError:
                pass

    return None


def prepare_info_fd(cmd: list[str]) -> tuple[list[str], int | None, int | None]:
    """Attach ``--info-fd FD`` to a direct ``bwrap`` command for fallback tracking.

    Returns:
        ``(modified_cmd, read_fd, write_fd)``. If ``cmd`` is not a direct
        ``bwrap`` invocation, returns ``(cmd, None, None)``.
    """
    if not cmd or Path(cmd[0]).name != "bwrap":
        return cmd, None, None

    r_fd, w_fd = os.pipe()
    os.set_inheritable(r_fd, False)
    os.set_inheritable(w_fd, True)

    new_cmd = [cmd[0], "--info-fd", str(w_fd), *cmd[1:]]
    return new_cmd, r_fd, w_fd


def parse_bwrap_info(raw: bytes | str) -> dict[str, Any]:
    """Parse JSON written by ``bwrap --info-fd``."""
    text = raw.decode(errors="replace") if isinstance(raw, bytes) else raw
    text = text.strip()
    if not text:
        return {}
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


def read_info_fd(r_fd: int, timeout: float = 1.0) -> dict[str, Any]:
    """Read and parse ``bwrap --info-fd`` output with a bounded timeout, then close ``r_fd``."""
    chunks: list[bytes] = []
    try:
        ready, _, _ = select.select([r_fd], [], [], timeout)
        if ready:
            while True:
                data = os.read(r_fd, 4096)
                if not data:
                    break
                chunks.append(data)
                more, _, _ = select.select([r_fd], [], [], 0.05)
                if not more:
                    break
    except (OSError, ValueError):
        pass
    finally:
        try:
            os.close(r_fd)
        except OSError:
            pass

    return parse_bwrap_info(b"".join(chunks))


def _count_current_uid_tasks(*, proc_root: Path = Path("/proc")) -> int | None:
    """Count current user's live tasks (threads) for safe ``RLIMIT_NPROC`` headroom calculation (#375)."""
    my_uid = os.getuid()
    total = 0
    try:
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                if os.lstat(entry).st_uid != my_uid:
                    continue
                task_dir = entry / "task"
                if task_dir.is_dir():
                    total += sum(1 for _ in task_dir.iterdir())
                else:
                    total += 1
            except OSError:
                continue
    except OSError:
        return None
    return total


def make_rlimit_nproc_preexec(
    resource_limits: dict[str, str] | None,
    *,
    proc_root: Path = Path("/proc"),
) -> Callable[[], None] | None:
    """Build a best-effort ``RLIMIT_NPROC`` fallback ``preexec_fn`` when ``systemd --user`` is absent (#375).

    Because ``RLIMIT_NPROC`` caps total tasks per UID across the host, grants
    ``TasksMax`` headroom above the user's current task count (clamped downward
    only relative to the existing soft/hard limit) so fork bombs hit a hard
    ceiling without breaking launches on busy desktops.
    """
    if not resource_limits:
        return None
    raw_tasks = (resource_limits.get("TasksMax") or "").strip()
    if not raw_tasks or raw_tasks.lower() == "infinity":
        return None
    try:
        tasks_max = int(raw_tasks)
    except ValueError:
        return None
    if tasks_max <= 0:
        return None

    current_tasks = _count_current_uid_tasks(proc_root=proc_root)
    target_limit = (current_tasks + tasks_max) if current_tasks is not None else max(tasks_max, 512)

    def _apply_nproc_fallback() -> None:
        cap = target_limit
        try:
            soft, hard = resource.getrlimit(resource.RLIMIT_NPROC)
            if hard != resource.RLIM_INFINITY:
                cap = min(cap, hard)
            if soft != resource.RLIM_INFINITY:
                cap = min(cap, soft)
            if cap > 0:
                resource.setrlimit(resource.RLIMIT_NPROC, (cap, cap))
        except (OSError, ValueError) as exc:
            try:
                os.write(
                    2,
                    f"Warning: Failed to apply RLIMIT_NPROC fallback ({cap}): {exc}\n".encode(),
                )
            except OSError:
                pass

    return _apply_nproc_fallback
