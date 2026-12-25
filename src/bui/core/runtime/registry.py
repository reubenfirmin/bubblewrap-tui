"""Runtime registry tracking active sandbox instances under ``$XDG_RUNTIME_DIR/bui/running/``."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bui.core.detection import RuntimeDirError, get_runtime_dir
from bui.core.fileutils import write_file_atomic


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def get_running_dir(running_dir: Path | None = None) -> Path:
    """Return the runtime registry directory (mode ``0o700``)."""
    if running_dir is not None:
        running_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        return running_dir

    try:
        base = get_runtime_dir() / "bui" / "running"
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        return base
    except (RuntimeDirError, OSError):
        fallback = Path(tempfile.gettempdir()) / f"bui-running-{os.getuid()}"
        fallback.mkdir(parents=True, exist_ok=True, mode=0o700)
        return fallback


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    """Atomically write runtime metadata JSON with ``0o600`` permissions."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = path.parent / f".{path.name}.{uuid.uuid4().hex[:8]}.tmp"
    content = json.dumps(data, indent=2) + "\n"
    try:
        write_file_atomic(tmp_path, content, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


@dataclass
class RunningInstance:
    """Metadata for a single active sandbox invocation."""

    instance_id: str
    compartment: str | None
    command: list[str]
    root_pid: int
    started_at: str = field(default_factory=_now_iso)
    child_pid: int | None = None
    systemd_unit: str | None = None
    cgroup_path: str | None = None
    detached: bool = False
    bound_dirs: list[dict[str, Any]] = field(default_factory=list)
    network_mode: str = "off"
    dbus_proxy_socket: str | None = None
    net_control_socket: str | None = None
    join_socket: str | None = None
    namespaces: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "instance_id": self.instance_id,
            "compartment": self.compartment,
            "command": list(self.command),
            "root_pid": self.root_pid,
            "child_pid": self.child_pid,
            "systemd_unit": self.systemd_unit,
            "cgroup_path": self.cgroup_path,
            "started_at": self.started_at,
            "detached": self.detached,
            "bound_dirs": list(self.bound_dirs),
            "network_mode": self.network_mode,
            "dbus_proxy_socket": self.dbus_proxy_socket,
            "net_control_socket": self.net_control_socket,
            "join_socket": self.join_socket,
            "namespaces": dict(self.namespaces),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RunningInstance:
        if not isinstance(data, dict):
            raise ValueError("Runtime instance metadata must be a JSON object")
        return cls(
            instance_id=str(data["instance_id"]),
            compartment=data.get("compartment"),
            command=[str(c) for c in data.get("command", [])],
            root_pid=int(data["root_pid"]),
            child_pid=int(data["child_pid"]) if data.get("child_pid") is not None else None,
            systemd_unit=data.get("systemd_unit"),
            cgroup_path=data.get("cgroup_path"),
            started_at=str(data.get("started_at") or _now_iso()),
            detached=bool(data.get("detached", False)),
            bound_dirs=list(data.get("bound_dirs", [])),
            network_mode=str(data.get("network_mode", "off")),
            dbus_proxy_socket=data.get("dbus_proxy_socket"),
            net_control_socket=data.get("net_control_socket"),
            join_socket=data.get("join_socket"),
            namespaces={str(k): int(v) for k, v in (data.get("namespaces") or {}).items()},
        )


def register_running_instance(
    instance: RunningInstance,
    *,
    running_dir: Path | None = None,
) -> Path:
    """Write a running instance record to ``<running_dir>/<instance_id>.json``."""
    target = get_running_dir(running_dir) / f"{instance.instance_id}.json"
    _atomic_write_json(target, instance.to_dict())
    return target


def update_running_instance(
    instance: RunningInstance,
    *,
    running_dir: Path | None = None,
) -> Path:
    """Update an existing running instance record atomically."""
    return register_running_instance(instance, running_dir=running_dir)


def unregister_running_instance(
    instance_id: str,
    *,
    running_dir: Path | None = None,
) -> None:
    """Remove a running instance record if present."""
    if "/" in instance_id or "\\" in instance_id or not instance_id:
        return
    rdir = get_running_dir(running_dir)
    (rdir / f"{instance_id}.json").unlink(missing_ok=True)
    (rdir / f"{instance_id}.net.sock").unlink(missing_ok=True)
    shutil.rmtree(rdir / f"{instance_id}.join.d", ignore_errors=True)


def _is_pid_alive(pid: int, proc_root: Path = Path("/proc")) -> bool:
    """Return True if ``pid`` exists and is not a zombie."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # Process exists, owned by another user
        return True

    stat_path = proc_root / str(pid) / "stat"
    try:
        stat_text = stat_path.read_text()
        # Process state is the field right after the closing ')' of comm
        rparen = stat_text.rfind(")")
        if rparen != -1:
            fields = stat_text[rparen + 2 :].split()
            if fields and fields[0] == "Z":
                return False
    except OSError:
        return False

    return True


def is_instance_alive(
    instance: RunningInstance,
    *,
    proc_root: Path = Path("/proc"),
) -> bool:
    """Check whether a registered sandbox instance still has live processes."""
    # Prefer cgroup v2 membership when available (authoritative across sessions/PID ns)
    if instance.cgroup_path:
        cgroup_dir = Path(instance.cgroup_path)
        procs_file = cgroup_dir / "cgroup.procs"
        if not cgroup_dir.exists():
            return False
        try:
            pids = [int(p) for p in procs_file.read_text().split() if p.strip().isdigit()]
            return len(pids) > 0
        except OSError:
            return False

    # Fallback: check recorded host PIDs
    if instance.child_pid is not None and _is_pid_alive(instance.child_pid, proc_root=proc_root):
        return True
    return _is_pid_alive(instance.root_pid, proc_root=proc_root)


def list_running_instances(
    *,
    prune_stale: bool = True,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
) -> list[RunningInstance]:
    """List live running sandbox instances, optionally pruning dead/corrupt records."""
    rdir = get_running_dir(running_dir)
    if not rdir.exists():
        return []

    live: list[RunningInstance] = []
    for entry in sorted(rdir.glob("*.json")):
        try:
            data = json.loads(entry.read_text())
            inst = RunningInstance.from_dict(data)
        except (OSError, ValueError, KeyError):
            if prune_stale:
                entry.unlink(missing_ok=True)
            continue

        if is_instance_alive(inst, proc_root=proc_root):
            live.append(inst)
        elif prune_stale:
            entry.unlink(missing_ok=True)

    live.sort(key=lambda i: (i.started_at, i.instance_id))
    return live


def get_running_instances_for(
    target: str,
    *,
    prune_stale: bool = True,
    running_dir: Path | None = None,
) -> list[RunningInstance]:
    """Find running instances matching an exact ``instance_id`` or ``compartment`` name."""
    instances = list_running_instances(prune_stale=prune_stale, running_dir=running_dir)
    exact = [i for i in instances if i.instance_id == target]
    if exact:
        return exact
    return [i for i in instances if i.compartment == target]
