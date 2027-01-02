"""Runtime registry tracking active sandbox instances under ``$XDG_RUNTIME_DIR/bui/running/``."""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bui.core.detection import RuntimeDirError, get_runtime_dir
from bui.core.fileutils import (
    atomic_write_json,
    ensure_private_dir,
    get_private_runtime_fallback_dir,
    utc_now_iso,
)
from bui.core.primitives.proc import (
    is_pid_alive as _primitives_is_pid_alive,
    read_pid_starttime,
)

_now_iso = utc_now_iso
_atomic_write_json = atomic_write_json

_INSTANCE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_SCOPE_UNIT_RE = re.compile(r"^bui-[a-zA-Z0-9_-]+\.scope$")


from bui.core.model.errors import BuiError


class RegistryStateError(BuiError, OSError):
    """Raised when runtime registry state cannot be read or verified safely (#191)."""


class RuntimeRegistrationError(BuiError, OSError):
    """Raised when registering a newly spawned sandbox instance fails (#191)."""


def is_valid_instance_id(instance_id: str) -> bool:
    """Return True if ``instance_id`` is a safe single-component identifier."""
    return isinstance(instance_id, str) and bool(_INSTANCE_ID_RE.match(instance_id))


def is_valid_scope_unit(unit: str | None) -> bool:
    """Return True if ``unit`` matches ``^bui-[a-zA-Z0-9_-]+\\.scope$``."""
    return isinstance(unit, str) and bool(_SCOPE_UNIT_RE.match(unit))


def _validate_optional_path(value: Any, field_name: str, *, require_absolute: bool = False) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if "\x00" in value or "\n" in value or "\r" in value:
        raise ValueError(f"Invalid control character in {field_name}")
    path = Path(value)
    if require_absolute and not path.is_absolute():
        raise ValueError(f"{field_name} must be an absolute path: {value!r}")
    parts = path.parts
    if ".." in parts:
        raise ValueError(f"Path traversal rejected in {field_name}: {value!r}")
    return value


def validate_cgroup_dir(
    cgroup_path: str | Path | None,
    *,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> Path | None:
    """Validate that ``cgroup_path`` resolves strictly beneath ``cgroup_root`` without symlinks (#203).

    Returns the resolved cgroup directory ``Path`` if valid and existing as a
    non-symlink directory strictly inside ``cgroup_root``, else ``None``.
    """
    if not cgroup_path:
        return None
    try:
        raw = str(cgroup_path)
        _validate_optional_path(raw, "cgroup_path", require_absolute=True)
        p = Path(raw)
        if p.is_symlink():
            return None
        root_resolved = cgroup_root.resolve()
        resolved = p.resolve()
        if resolved == root_resolved or not resolved.is_relative_to(root_resolved):
            return None
        # Reject any symlink component between cgroup_root and resolved
        rel = p.relative_to(cgroup_root) if p.is_relative_to(cgroup_root) else resolved.relative_to(root_resolved)
        cur = root_resolved
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                return None
        if not resolved.is_dir():
            return None
        return resolved
    except (OSError, ValueError):
        return None


def _validate_private_registry_subdir(path: Path) -> None:
    """Validate an existing runtime registry subdirectory is user-owned, non-symlink, and mode 0700."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as e:
        raise RegistryStateError(f"Cannot inspect runtime registry path {path}: {e}") from e
    if stat.S_ISLNK(st.st_mode):
        raise RegistryStateError(f"Runtime registry path {path} is a symlink")
    if not stat.S_ISDIR(st.st_mode):
        raise RegistryStateError(f"Runtime registry path {path} is not a directory")
    if st.st_uid != os.getuid():
        raise RegistryStateError(
            f"Runtime registry path {path} is not owned by uid {os.getuid()} (found {st.st_uid})"
        )
    if (st.st_mode & 0o077) != 0:
        raise RegistryStateError(
            f"Runtime registry path {path} has insecure permissions {oct(st.st_mode & 0o777)} (expected 0o700)"
        )


def _candidate_running_dirs(
    running_dir: Path | None = None,
    *,
    strict: bool = False,
) -> list[Path]:
    """Return candidate runtime registry directories in priority order (#191).

    Covers both ``$XDG_RUNTIME_DIR/bui/running`` and the private fallback
    ``$XDG_STATE_HOME/bui/runtime/running`` (plus legacy ``$XDG_STATE_HOME/bui/running``)
    so strict lookups never miss live instances written during a session fallback.
    When ``strict=True``, an existing but invalid/untrusted ``XDG_RUNTIME_DIR``
    (or ``bui``/``running`` subdirectory) raises :class:`RegistryStateError`
    instead of silently skipping that location.
    """
    if running_dir is not None:
        return [running_dir]

    candidates: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        if p not in seen:
            seen.add(p)
            candidates.append(p)

    try:
        rt_dir = get_runtime_dir()
    except (RuntimeDirError, OSError, PermissionError) as e:
        if strict:
            raw_rt = os.environ.get("XDG_RUNTIME_DIR")
            if raw_rt:
                try:
                    os.lstat(raw_rt)
                except FileNotFoundError:
                    pass
                else:
                    raise RegistryStateError(
                        f"Cannot safely inspect runtime registry under XDG_RUNTIME_DIR: {e}"
                    ) from e
            elif not isinstance(e, RuntimeDirError):
                raise RegistryStateError(
                    f"Cannot safely inspect default runtime registry: {e}"
                ) from e
    else:
        if strict:
            _validate_private_registry_subdir(rt_dir / "bui")
            _validate_private_registry_subdir(rt_dir / "bui" / "running")
        _add(rt_dir / "bui" / "running")

    from bui.core.paths import get_state_dir

    state_dir = get_state_dir()
    if strict:
        # Validate fallback state registry dirs without falsely failing on 0o755 legacy state_dir (#314 / M-09).
        try:
            st_state = os.lstat(state_dir)
        except FileNotFoundError:
            st_state = None
        except OSError as e:
            raise RegistryStateError(
                f"Cannot inspect state directory {state_dir}: {e}"
            ) from e
        if st_state is not None:
            if stat.S_ISLNK(st_state.st_mode):
                raise RegistryStateError(f"Runtime state directory {state_dir} is a symlink")
            if not stat.S_ISDIR(st_state.st_mode):
                raise RegistryStateError(f"Runtime state directory {state_dir} is not a directory")
            if st_state.st_uid != os.getuid():
                raise RegistryStateError(
                    f"Runtime state directory {state_dir} is not owned by uid {os.getuid()} (found {st_state.st_uid})"
                )
        _validate_private_registry_subdir(state_dir / "runtime")
        _validate_private_registry_subdir(state_dir / "runtime" / "running")
        _validate_private_registry_subdir(state_dir / "running")
    _add(state_dir / "runtime" / "running")
    _add(state_dir / "running")
    return candidates


def get_running_dir(running_dir: Path | None = None) -> Path:
    """Return the runtime registry directory (user-owned, non-symlink, mode ``0o700``)."""
    if running_dir is not None:
        return ensure_private_dir(running_dir)

    try:
        bui_rt = ensure_private_dir(get_runtime_dir() / "bui")
        return ensure_private_dir(bui_rt / "running")
    except (RuntimeDirError, OSError, PermissionError):
        return get_private_runtime_fallback_dir("running")


@dataclass
class RunningInstance:
    """Metadata for a single active sandbox invocation."""

    instance_id: str
    compartment: str | None
    command: list[str]
    root_pid: int
    started_at: str = field(default_factory=_now_iso)
    child_pid: int | None = None
    root_pid_starttime: int | None = None
    child_pid_starttime: int | None = None
    systemd_unit: str | None = None
    cgroup_path: str | None = None
    detached: bool = False
    bound_dirs: list[dict[str, Any]] = field(default_factory=list)
    network_mode: str = "off"
    display_mode: str = "none"
    media_mode: str = "none"
    dbus_proxy_socket: str | None = None
    net_control_socket: str | None = None
    vfiles_dir: str | None = None
    namespaces: dict[str, int] = field(default_factory=dict)
    paused_mode: str | None = None
    paused_pids: list[dict[str, int | None]] = field(default_factory=list)
    # Non-sensitive launch options for safe Inspector Restart Now (#310, #324)
    no_secrets: bool = False
    secret_names: list[str] = field(default_factory=list)
    has_custom_overrides: bool = False
    custom_override_reasons: list[str] = field(default_factory=list)
    policy: str = ""
    resource_limits: dict[str, str] = field(default_factory=dict)
    limits_enforced: bool = True

    def __post_init__(self) -> None:
        if not is_valid_instance_id(self.instance_id):
            raise ValueError(f"Invalid runtime instance_id: {self.instance_id!r}")
        if self.compartment is not None:
            from bui.core.compartments.model import validate_compartment_name

            try:
                self.compartment = validate_compartment_name(self.compartment)
            except Exception as e:
                raise ValueError(f"Invalid runtime compartment name: {self.compartment!r}") from e
        if self.systemd_unit is not None and not is_valid_scope_unit(self.systemd_unit):
            raise ValueError(f"Invalid systemd scope unit name: {self.systemd_unit!r}")
        self.cgroup_path = _validate_optional_path(self.cgroup_path, "cgroup_path", require_absolute=True)
        self.dbus_proxy_socket = _validate_optional_path(self.dbus_proxy_socket, "dbus_proxy_socket")
        self.net_control_socket = _validate_optional_path(self.net_control_socket, "net_control_socket")
        self.vfiles_dir = _validate_optional_path(self.vfiles_dir, "vfiles_dir")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "instance_id": self.instance_id,
            "compartment": self.compartment,
            "command": list(self.command),
            "root_pid": self.root_pid,
            "child_pid": self.child_pid,
            "root_pid_starttime": self.root_pid_starttime,
            "child_pid_starttime": self.child_pid_starttime,
            "systemd_unit": self.systemd_unit,
            "cgroup_path": self.cgroup_path,
            "started_at": self.started_at,
            "detached": self.detached,
            "bound_dirs": list(self.bound_dirs),
            "network_mode": self.network_mode,
            "display_mode": self.display_mode,
            "media_mode": self.media_mode,
            "dbus_proxy_socket": self.dbus_proxy_socket,
            "net_control_socket": self.net_control_socket,
            "vfiles_dir": self.vfiles_dir,
            "namespaces": dict(self.namespaces),
            "paused_mode": self.paused_mode,
            "paused_pids": list(self.paused_pids),
            "no_secrets": bool(self.no_secrets),
            "secret_names": list(self.secret_names),
            "has_custom_overrides": bool(self.has_custom_overrides),
            "custom_override_reasons": list(self.custom_override_reasons),
            "policy": self.policy,
            "resource_limits": dict(self.resource_limits),
            "limits_enforced": bool(self.limits_enforced),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RunningInstance:
        if not isinstance(data, dict):
            raise ValueError("Runtime instance metadata must be a JSON object")
        raw_paused_pids = data.get("paused_pids") or []
        paused_pids: list[dict[str, int | None]] = []
        if isinstance(raw_paused_pids, list):
            for entry in raw_paused_pids:
                if isinstance(entry, dict) and entry.get("pid") is not None:
                    try:
                        pid_val = int(entry["pid"])
                        st_val = (
                            int(entry["starttime"])
                            if entry.get("starttime") is not None
                            else None
                        )
                        paused_pids.append({"pid": pid_val, "starttime": st_val})
                    except (TypeError, ValueError):
                        continue
        raw_paused_mode = data.get("paused_mode")
        paused_mode = str(raw_paused_mode) if raw_paused_mode in ("cgroup.freeze", "sigstop") else None
        raw_secret_names = data.get("secret_names") or []
        secret_names: list[str] = []
        if isinstance(raw_secret_names, list):
            for item in raw_secret_names:
                key = str(item).strip()
                if key and "=" not in key and not any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in key):
                    secret_names.append(key)
        raw_override_reasons = data.get("custom_override_reasons") or []
        override_reasons: list[str] = []
        if isinstance(raw_override_reasons, list):
            for r in raw_override_reasons:
                reason = str(r).strip()
                if reason and not any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in reason):
                    override_reasons.append(reason)

        raw_policy = str(data.get("policy") or "").strip()
        if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in raw_policy):
            raw_policy = ""

        raw_limits = data.get("resource_limits") or {}
        resource_limits: dict[str, str] = {}
        if isinstance(raw_limits, dict):
            for k, v in raw_limits.items():
                ks = str(k).strip()
                vs = str(v).strip()
                if (
                    ks in ("TasksMax", "MemoryMax", "CPUQuota")
                    and vs
                    and not any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in vs)
                ):
                    resource_limits[ks] = vs
        limits_enforced = bool(data.get("limits_enforced", True))

        return cls(
            instance_id=str(data["instance_id"]),
            compartment=data.get("compartment"),
            command=[str(c) for c in data.get("command", [])],
            root_pid=int(data["root_pid"]),
            child_pid=int(data["child_pid"]) if data.get("child_pid") is not None else None,
            root_pid_starttime=(
                int(data["root_pid_starttime"]) if data.get("root_pid_starttime") is not None else None
            ),
            child_pid_starttime=(
                int(data["child_pid_starttime"]) if data.get("child_pid_starttime") is not None else None
            ),
            systemd_unit=data.get("systemd_unit"),
            cgroup_path=data.get("cgroup_path"),
            started_at=str(data.get("started_at") or _now_iso()),
            detached=bool(data.get("detached", False)),
            bound_dirs=list(data.get("bound_dirs", [])),
            network_mode=str(data.get("network_mode", "off")),
            display_mode=str(data.get("display_mode") or "none"),
            media_mode=str(data.get("media_mode") or "none"),
            dbus_proxy_socket=data.get("dbus_proxy_socket"),
            net_control_socket=data.get("net_control_socket"),
            vfiles_dir=data.get("vfiles_dir"),
            namespaces={str(k): int(v) for k, v in (data.get("namespaces") or {}).items()},
            paused_mode=paused_mode,
            paused_pids=paused_pids,
            no_secrets=bool(data.get("no_secrets", False)),
            secret_names=secret_names,
            has_custom_overrides=bool(data.get("has_custom_overrides", False)),
            custom_override_reasons=override_reasons,
            policy=raw_policy,
            resource_limits=resource_limits,
            limits_enforced=limits_enforced,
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
    """Remove a running instance record if present across candidate registry dirs."""
    if not is_valid_instance_id(instance_id):
        return
    rdirs: list[Path] = []
    seen: set[Path] = set()
    try:
        primary = get_running_dir(running_dir)
        rdirs.append(primary)
        seen.add(primary)
    except (RuntimeDirError, OSError, PermissionError):
        pass
    for candidate in _candidate_running_dirs(running_dir):
        if candidate not in seen:
            seen.add(candidate)
            rdirs.append(candidate)
    for rdir in rdirs:
        if not rdir.exists():
            continue
        fwd_sock = rdir / f"{instance_id}.fwd.sock"
        if fwd_sock.exists():
            try:
                from bui.core.net.port_forwarder import PortForwardError, stop_instance_forwarder

                stop_instance_forwarder(instance_id, running_dir=rdir)
            except (PortForwardError, OSError):
                fwd_sock.unlink(missing_ok=True)
        (rdir / f"{instance_id}.json").unlink(missing_ok=True)
        (rdir / f"{instance_id}.net.sock").unlink(missing_ok=True)
        try:
            from bui.core.net.port_forwarder import get_net_control_token_path

            get_net_control_token_path(rdir / f"{instance_id}.net.sock").unlink(missing_ok=True)
        except OSError:
            pass


def _is_pid_alive(
    pid: int,
    proc_root: Path = Path("/proc"),
    *,
    expected_starttime: int | None = None,
    strict: bool = False,
) -> bool:
    """Return True if ``pid`` exists, is not a zombie, and matches ``expected_starttime``."""
    try:
        return _primitives_is_pid_alive(
            pid,
            proc_root,
            expected_starttime=expected_starttime,
            strict=strict,
        )
    except OSError as e:
        stat_path = proc_root / str(pid) / "stat"
        raise RegistryStateError(
            f"Cannot verify liveness of PID {pid} ({stat_path}): {e}"
        ) from e


def is_instance_alive(
    instance: RunningInstance,
    *,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    strict: bool = False,
) -> bool:
    """Check whether a registered sandbox instance still has live processes."""
    # Prefer cgroup v2 membership when available (authoritative across sessions/PID ns)
    if instance.cgroup_path:
        try:
            cgroup_dir = validate_cgroup_dir(instance.cgroup_path, cgroup_root=cgroup_root)
        except OSError as e:
            if strict:
                raise RegistryStateError(
                    f"Cannot validate cgroup {instance.cgroup_path} for instance {instance.instance_id}: {e}"
                ) from e
            return True
        if cgroup_dir is None:
            if strict:
                try:
                    raw_cg = Path(instance.cgroup_path)
                    root_resolved = cgroup_root.resolve()
                    if (
                        raw_cg.is_absolute()
                        and not raw_cg.is_symlink()
                        and raw_cg.is_relative_to(root_resolved)
                    ):
                        os.lstat(raw_cg)
                except FileNotFoundError:
                    return False
                except OSError as e:
                    raise RegistryStateError(
                        f"Cannot inspect cgroup {instance.cgroup_path} for instance {instance.instance_id}: {e}"
                    ) from e
            return False
        uncertain_err: OSError | None = None
        for procs_file in (cgroup_dir / "cgroup.procs", cgroup_dir / "payload" / "cgroup.procs"):
            try:
                if procs_file.is_symlink():
                    continue
                if procs_file.exists():
                    pids = [int(p) for p in procs_file.read_text().split() if p.strip().isdigit()]
                    if pids:
                        return True
            except FileNotFoundError:
                continue
            except OSError as e:
                if strict:
                    raise RegistryStateError(
                        f"Cannot read cgroup membership {procs_file} for instance {instance.instance_id}: {e}"
                    ) from e
                uncertain_err = e
        if uncertain_err is not None:
            # Conservatively treat unreadable cgroup membership as uncertain/alive (#191)
            return True
        return False

    # Fallback: check recorded host PIDs with starttime anti-reuse guard.
    # On real /proc, fail closed when neither cgroup_path nor any PID starttime
    # is available so recycled host PIDs can never masquerade as live (#314 / M-11).
    require_starttime = proc_root == Path("/proc")
    if require_starttime and instance.root_pid_starttime is None and instance.child_pid_starttime is None:
        return False
    if instance.child_pid is not None and (
        not require_starttime or instance.child_pid_starttime is not None
    ):
        if _is_pid_alive(
            instance.child_pid,
            proc_root=proc_root,
            expected_starttime=instance.child_pid_starttime,
            strict=strict,
        ):
            return True
    if require_starttime and instance.root_pid_starttime is None:
        return False
    return _is_pid_alive(
        instance.root_pid,
        proc_root=proc_root,
        expected_starttime=instance.root_pid_starttime,
        strict=strict,
    )


def list_running_instances(
    *,
    prune_stale: bool = True,
    strict: bool = False,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> list[RunningInstance]:
    """List live running sandbox instances, optionally pruning confirmed-dead records.

    Scans both ``$XDG_RUNTIME_DIR/bui/running`` and the private state fallback
    ``$XDG_STATE_HOME/bui/runtime/running`` (when ``running_dir`` is omitted).
    Uses ``os.scandir`` so ``PermissionError`` is never swallowed by ``Path.glob``.
    Malformed or unreadable ``.json`` records are never deleted (even when
    ``prune_stale=True``). When ``strict=True``, any malformed/unreadable record,
    directory listing error, or uncertain liveness check raises
    :class:`RegistryStateError` (#191).
    """
    live: list[RunningInstance] = []
    seen_ids: set[str] = set()

    for rdir in _candidate_running_dirs(running_dir, strict=strict):
        try:
            with os.scandir(rdir) as it:
                entries = sorted(
                    (Path(e.path) for e in it if e.name.endswith(".json")),
                    key=lambda p: p.name,
                )
        except FileNotFoundError:
            continue
        except OSError as e:
            if strict:
                raise RegistryStateError(f"Cannot list runtime registry {rdir}: {e}") from e
            continue

        for entry in entries:
            try:
                raw_text = entry.read_text()
                data = json.loads(raw_text)
                inst = RunningInstance.from_dict(data)
            except FileNotFoundError:
                continue
            except (OSError, ValueError, KeyError) as e:
                if strict:
                    raise RegistryStateError(
                        f"Malformed or unreadable runtime record {entry}: {e}"
                    ) from e
                # Never delete malformed or unreadable records (#191)
                continue

            if is_instance_alive(
                inst,
                proc_root=proc_root,
                cgroup_root=cgroup_root,
                strict=strict,
            ):
                if inst.instance_id not in seen_ids:
                    seen_ids.add(inst.instance_id)
                    live.append(inst)
            elif prune_stale:
                entry.unlink(missing_ok=True)
                # Also prune orphaned per-instance control/forwarder sockets & auth tokens (#318, #343).
                (rdir / f"{inst.instance_id}.net.sock").unlink(missing_ok=True)
                (rdir / f"{inst.instance_id}.fwd.sock").unlink(missing_ok=True)
                try:
                    from bui.core.net.port_forwarder import get_net_control_token_path

                    get_net_control_token_path(rdir / f"{inst.instance_id}.net.sock").unlink(
                        missing_ok=True
                    )
                except OSError:
                    pass

    live.sort(key=lambda i: (i.started_at, i.instance_id))
    return live


def get_running_instances_for_compartment(
    compartment: str,
    *,
    prune_stale: bool = False,
    strict: bool = True,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> list[RunningInstance]:
    """Find running instances belonging strictly to ``compartment`` (never matches ``instance_id``)."""
    instances = list_running_instances(
        prune_stale=prune_stale,
        strict=strict,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=cgroup_root,
    )
    return [i for i in instances if i.compartment == compartment]


def get_running_instances_for(
    target: str,
    *,
    prune_stale: bool = True,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> list[RunningInstance]:
    """Find running instances matching an exact ``instance_id`` or ``compartment`` name."""
    instances = list_running_instances(
        prune_stale=prune_stale,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=cgroup_root,
    )
    exact = [i for i in instances if i.instance_id == target]
    if exact:
        return exact
    return [i for i in instances if i.compartment == target]
