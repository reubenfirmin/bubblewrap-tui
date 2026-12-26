"""Cgroup v2 + /proc process inspection and lifecycle control for running sandboxes."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bui.core.runtime.registry import (
    RunningInstance,
    _is_pid_alive,
    is_instance_alive,
    is_valid_scope_unit,
    list_running_instances,
    read_pid_starttime,
    unregister_running_instance,
    update_running_instance,
)
from bui.core.runtime.scope import find_scope_cgroup_path


class RuntimeControlError(Exception):
    """Raised when inspecting or controlling a running sandbox fails."""


@dataclass
class ProcessInfo:
    """Host and inner-namespace metadata for a single sandboxed process."""

    pid: int
    ppid: int
    name: str
    state: str
    cmdline: str
    ns_pid: int | None = None
    rss_bytes: int = 0
    cpu_ticks: int = 0
    children: list[ProcessInfo] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "ns_pid": self.ns_pid,
            "name": self.name,
            "state": self.state,
            "cmdline": self.cmdline,
            "rss_bytes": self.rss_bytes,
            "cpu_ticks": self.cpu_ticks,
            "children": [c.to_dict() for c in self.children],
        }


@dataclass
class InstanceSnapshot:
    """Point-in-time inspection snapshot for a running sandbox instance."""

    instance: RunningInstance
    status: str  # "running" or "paused"
    processes: list[ProcessInfo]
    process_tree: list[ProcessInfo]
    memory_bytes: int
    cpu_usage_usec: int | None = None
    cpu_percent: float | None = None
    net_rx_bytes: int | None = None
    net_tx_bytes: int | None = None
    net_rx_rate: float | None = None
    net_tx_rate: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "instance": self.instance.to_dict(),
            "status": self.status,
            "process_count": len(self.processes),
            "memory_bytes": self.memory_bytes,
            "cpu_usage_usec": self.cpu_usage_usec,
            "cpu_percent": self.cpu_percent,
            "net_rx_bytes": self.net_rx_bytes,
            "net_tx_bytes": self.net_tx_bytes,
            "net_rx_rate": self.net_rx_rate,
            "net_tx_rate": self.net_tx_rate,
            "processes": [p.to_dict() for p in self.processes],
            "process_tree": [p.to_dict() for p in self.process_tree],
        }


class CpuRateTracker:
    """Computes live CPU percentage from consecutive monotonic ``cpu_usage_usec`` samples."""

    def __init__(self, *, min_interval: float = 0.2) -> None:
        self._min_interval = min_interval
        # key -> (monotonic_sec, cpu_usec, last_percent)
        self._samples: dict[str, tuple[float, int, float | None]] = {}

    def update(
        self,
        key: str,
        cpu_usec: int | None,
        *,
        now: float | None = None,
    ) -> float | None:
        if cpu_usec is None:
            self._samples.pop(key, None)
            return None
        t = time.monotonic() if now is None else now
        prev = self._samples.get(key)
        if prev is None:
            self._samples[key] = (t, cpu_usec, None)
            return None
        prev_t, prev_usec, prev_pct = prev
        dt = t - prev_t
        if dt < self._min_interval:
            return prev_pct
        dusec = max(0, cpu_usec - prev_usec)
        pct = (dusec / (dt * 1_000_000.0)) * 100.0
        self._samples[key] = (t, cpu_usec, pct)
        return pct

    def apply_to_snapshots(
        self,
        snapshots: list[InstanceSnapshot],
        *,
        now: float | None = None,
        prune: bool = True,
    ) -> None:
        """Populate ``snap.cpu_percent`` in place for each snapshot."""
        t = time.monotonic() if now is None else now
        active: set[str] = set()
        for snap in snapshots:
            iid = snap.instance.instance_id
            active.add(iid)
            snap.cpu_percent = self.update(iid, snap.cpu_usage_usec, now=t)
        if prune:
            for k in list(self._samples):
                if k not in active:
                    del self._samples[k]


class NetRateTracker:
    """Computes live RX/TX byte rates (bytes/sec) from consecutive monotonic samples."""

    def __init__(self, *, min_interval: float = 0.2) -> None:
        self._min_interval = min_interval
        # key -> (monotonic_sec, rx_bytes, tx_bytes, last_rx_rate, last_tx_rate)
        self._samples: dict[str, tuple[float, int, int, float | None, float | None]] = {}

    def update(
        self,
        key: str,
        rx_bytes: int | None,
        tx_bytes: int | None,
        *,
        now: float | None = None,
    ) -> tuple[float | None, float | None]:
        if rx_bytes is None or tx_bytes is None:
            self._samples.pop(key, None)
            return None, None
        t = time.monotonic() if now is None else now
        prev = self._samples.get(key)
        if prev is None:
            self._samples[key] = (t, rx_bytes, tx_bytes, None, None)
            return None, None
        prev_t, prev_rx, prev_tx, prev_rx_rate, prev_tx_rate = prev
        dt = t - prev_t
        if dt < self._min_interval:
            return prev_rx_rate, prev_tx_rate
        drx = max(0, rx_bytes - prev_rx)
        dtx = max(0, tx_bytes - prev_tx)
        rx_rate = drx / dt
        tx_rate = dtx / dt
        self._samples[key] = (t, rx_bytes, tx_bytes, rx_rate, tx_rate)
        return rx_rate, tx_rate

    def apply_to_snapshots(
        self,
        snapshots: list[InstanceSnapshot],
        *,
        now: float | None = None,
        prune: bool = True,
    ) -> None:
        """Populate ``snap.net_rx_rate`` and ``snap.net_tx_rate`` in place."""
        t = time.monotonic() if now is None else now
        active: set[str] = set()
        for snap in snapshots:
            iid = snap.instance.instance_id
            active.add(iid)
            rx_rate, tx_rate = self.update(
                iid, snap.net_rx_bytes, snap.net_tx_bytes, now=t
            )
            snap.net_rx_rate = rx_rate
            snap.net_tx_rate = tx_rate
        if prune:
            for k in list(self._samples):
                if k not in active:
                    del self._samples[k]


def parse_proc_net_dev(path: Path) -> tuple[int, int] | None:
    """Parse ``/proc/<pid>/net/dev`` and sum non-loopback ``(rx_bytes, tx_bytes)``.

    Returns ``None`` if the file cannot be read or contains no non-``lo``
    interfaces (e.g., an ``--unshare-net`` offline sandbox).
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    total_rx = 0
    total_tx = 0
    found_iface = False
    for line in text.splitlines()[2:]:
        if ":" not in line:
            continue
        iface, rest = line.split(":", 1)
        iface = iface.strip()
        if not iface or iface == "lo":
            continue
        cols = rest.split()
        if len(cols) < 9:
            continue
        try:
            rx = int(cols[0])
            tx = int(cols[8])
        except ValueError:
            continue
        total_rx += rx
        total_tx += tx
        found_iface = True

    return (total_rx, total_tx) if found_iface else None


def _is_pasta_proc(proc: ProcessInfo) -> bool:
    if proc.name == "pasta":
        return True
    first = proc.cmdline.split()[0] if proc.cmdline else ""
    return Path(first).name == "pasta" if first else False


def _is_infra_proc(proc: ProcessInfo) -> bool:
    if _is_pasta_proc(proc) or proc.name == "bwrap":
        return True
    return (
        ("dns_proxy.py" in proc.cmdline and "bui-net-" in proc.cmdline)
        or "control_server.py" in proc.cmdline
    )


def _read_netns_link(proc_dir: Path) -> str | None:
    try:
        return os.readlink(proc_dir / "ns" / "net")
    except OSError:
        return None


def read_instance_net_bytes(
    instance: RunningInstance,
    processes: list[ProcessInfo],
    *,
    proc_root: Path = Path("/proc"),
    host_netns: str | None = None,
) -> tuple[int | None, int | None]:
    """Read cumulative non-loopback ``(rx_bytes, tx_bytes)`` for an isolated instance.

    Returns ``(None, None)`` for shared-host ``full`` mode (to avoid reporting
    host-wide traffic as per-compartment traffic) and ``offline`` mode.
    """
    if instance.network_mode in ("full", "offline") or not processes:
        return None, None

    if host_netns is None:
        host_netns = _read_netns_link(proc_root / "self")

    # Skip host-side pasta; prefer inner app processes, falling back to infra
    # helpers (control_server.py / dns_proxy.py) in the same isolated netns in
    # case an app process sets PR_SET_DUMPABLE=0.
    candidates = sorted(
        (p for p in processes if not _is_pasta_proc(p)),
        key=lambda p: (
            0 if not _is_infra_proc(p) else 1,
            0 if (p.ns_pid is not None and p.ns_pid != p.pid) else 1,
            p.pid,
        ),
    )

    seen_ns: set[str] = set()
    total_rx = 0
    total_tx = 0
    found_any = False
    fallback_candidates: list[Path] = []

    for proc in candidates:
        proc_dir = proc_root / str(proc.pid)
        dev_path = proc_dir / "net" / "dev"
        if not dev_path.exists():
            continue
        ns = _read_netns_link(proc_dir)
        if ns is not None:
            if host_netns is not None and ns == host_netns:
                continue
            if ns in seen_ns:
                continue
            parsed = parse_proc_net_dev(dev_path)
            if parsed is not None:
                seen_ns.add(ns)
                total_rx += parsed[0]
                total_tx += parsed[1]
                found_any = True
        else:
            fallback_candidates.append(dev_path)

    if not found_any:
        for dev_path in fallback_candidates:
            parsed = parse_proc_net_dev(dev_path)
            if parsed is not None:
                return parsed[0], parsed[1]
        return None, None

    return total_rx, total_tx


def read_process_info(pid: int, *, proc_root: Path = Path("/proc")) -> ProcessInfo | None:
    """Read host PID, inner NSpid, PPid, RSS, state, cmdline, and CPU ticks from /proc."""
    proc_dir = proc_root / str(pid)
    status_path = proc_dir / "status"
    try:
        status_text = status_path.read_text()
    except OSError:
        return None

    name = ""
    state = "?"
    ppid = 0
    ns_pid: int | None = None
    rss_bytes = 0

    for line in status_text.splitlines():
        if line.startswith("Name:"):
            name = line.split(":", 1)[1].strip()
        elif line.startswith("State:"):
            parts = line.split(":", 1)[1].strip().split()
            if parts:
                state = parts[0]
        elif line.startswith("PPid:"):
            val = line.split(":", 1)[1].strip()
            if val.isdigit():
                ppid = int(val)
        elif line.startswith("NSpid:"):
            vals = [v for v in line.split(":", 1)[1].split() if v.isdigit()]
            if len(vals) >= 2:
                # Last entry is the PID in the innermost PID namespace
                ns_pid = int(vals[-1])
            elif len(vals) == 1:
                ns_pid = int(vals[0])
        elif line.startswith("VmRSS:"):
            parts = line.split(":", 1)[1].strip().split()
            if parts and parts[0].isdigit():
                rss_bytes = int(parts[0]) * 1024

    cmdline = ""
    try:
        raw_cmd = (proc_dir / "cmdline").read_bytes()
        if raw_cmd:
            cmdline = " ".join(
                part.decode(errors="replace") for part in raw_cmd.split(b"\x00") if part
            )
    except OSError:
        pass
    if not cmdline:
        cmdline = f"[{name}]" if name else f"[pid {pid}]"

    cpu_ticks = 0
    try:
        stat_text = (proc_dir / "stat").read_text()
        rparen = stat_text.rfind(")")
        if rparen != -1:
            fields = stat_text[rparen + 2 :].split()
            # After comm: 0=state, 1=ppid, ..., 11=utime, 12=stime
            if len(fields) > 12:
                cpu_ticks = int(fields[11]) + int(fields[12])
    except (OSError, ValueError):
        pass

    return ProcessInfo(
        pid=pid,
        ppid=ppid,
        name=name,
        state=state,
        cmdline=cmdline,
        ns_pid=ns_pid,
        rss_bytes=rss_bytes,
        cpu_ticks=cpu_ticks,
    )


def _collect_descendant_pids(seed_pids: list[int], *, proc_root: Path = Path("/proc")) -> list[int]:
    """Collect seed PIDs and all descendants by walking ``/proc``.

    Prefers direct ``/proc/<pid>/task/*/children`` lookups (O(sandbox processes))
    and only falls back to a full ``/proc`` PPid scan when ``children`` files
    are unavailable.
    """
    seen: list[int] = []
    seen_set: set[int] = set()
    queue = [p for p in seed_pids if p > 0]
    found_children_file = False

    while queue:
        cur = queue.pop(0)
        if cur in seen_set:
            continue
        pid_dir = proc_root / str(cur)
        if not pid_dir.exists():
            continue
        seen.append(cur)
        seen_set.add(cur)

        main_children = pid_dir / "task" / str(cur) / "children"
        if main_children.exists():
            found_children_file = True
            try:
                for tok in main_children.read_text().split():
                    if tok.isdigit():
                        cpid = int(tok)
                        if cpid not in seen_set:
                            queue.append(cpid)
            except OSError:
                pass

        task_dir = pid_dir / "task"
        if task_dir.exists():
            try:
                for t in task_dir.iterdir():
                    if t.name == str(cur):
                        continue
                    cfile = t / "children"
                    if cfile.exists():
                        found_children_file = True
                        for tok in cfile.read_text().split():
                            if tok.isdigit():
                                cpid = int(tok)
                                if cpid not in seen_set:
                                    queue.append(cpid)
            except OSError:
                pass

    if found_children_file or not seen:
        return seen

    # Fallback for kernels without CONFIG_PROC_CHILDREN or minimal test /proc trees
    ppid_map: dict[int, list[int]] = {}
    if proc_root.exists():
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            p = int(entry.name)
            try:
                for line in (entry / "status").read_text().splitlines():
                    if line.startswith("PPid:"):
                        parent = int(line.split(":", 1)[1].strip())
                        ppid_map.setdefault(parent, []).append(p)
                        break
            except (OSError, ValueError):
                continue

    fallback_queue = list(seen)
    while fallback_queue:
        cur = fallback_queue.pop(0)
        for cpid in ppid_map.get(cur, []):
            if cpid not in seen_set and (proc_root / str(cpid)).exists():
                seen.append(cpid)
                seen_set.add(cpid)
                fallback_queue.append(cpid)

    return seen


def _resolve_instance_cgroup(
    instance: RunningInstance,
    *,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> Path | None:
    """Resolve an instance's cgroup v2 directory, lazily recovering from spawn races.

    At the instant ``pty.fork()`` returns, ``systemd-run --user --scope`` has
    not yet created the transient scope unit, so ``instance.cgroup_path`` is
    often ``None`` initially. Lazily resolving ``instance.systemd_unit`` here
    recovers full cgroup v2 CPU/memory/freeze/PID tracking on the first poll.
    """
    if instance.cgroup_path:
        cg_dir = Path(instance.cgroup_path)
        if cg_dir.exists():
            return cg_dir

    if instance.systemd_unit:
        found = find_scope_cgroup_path(
            instance.systemd_unit,
            pid=instance.root_pid,
            cgroup_root=cgroup_root,
            proc_root=proc_root,
        )
        if found is not None:
            instance.cgroup_path = str(found)
            return found

    return None


def get_instance_pids(
    instance: RunningInstance,
    *,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> list[int]:
    """Return exact host PIDs belonging to a running sandbox instance."""
    cg_dir = _resolve_instance_cgroup(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    if cg_dir is not None:
        procs_file = cg_dir / "cgroup.procs"
        try:
            if procs_file.exists():
                pids = [int(p) for p in procs_file.read_text().split() if p.strip().isdigit()]
                return sorted(set(pids))
        except OSError:
            pass

    seeds: list[int] = []
    if instance.root_pid > 0:
        if (
            instance.root_pid_starttime is None
            or read_pid_starttime(instance.root_pid, proc_root=proc_root) == instance.root_pid_starttime
        ):
            seeds.append(instance.root_pid)
    if instance.child_pid is not None and instance.child_pid not in seeds:
        if (
            instance.child_pid_starttime is None
            or read_pid_starttime(instance.child_pid, proc_root=proc_root) == instance.child_pid_starttime
        ):
            seeds.append(instance.child_pid)
    return sorted(_collect_descendant_pids(seeds, proc_root=proc_root))


def build_process_tree(processes: list[ProcessInfo]) -> list[ProcessInfo]:
    """Build a parent->children tree from a flat list of ProcessInfo objects."""
    by_pid: dict[int, ProcessInfo] = {}
    for proc in processes:
        # Clone node without stale children lists
        by_pid[proc.pid] = ProcessInfo(
            pid=proc.pid,
            ppid=proc.ppid,
            name=proc.name,
            state=proc.state,
            cmdline=proc.cmdline,
            ns_pid=proc.ns_pid,
            rss_bytes=proc.rss_bytes,
            cpu_ticks=proc.cpu_ticks,
        )

    roots: list[ProcessInfo] = []
    for pid in sorted(by_pid):
        node = by_pid[pid]
        parent = by_pid.get(node.ppid)
        if parent is not None and parent.pid != node.pid:
            parent.children.append(node)
        else:
            roots.append(node)

    return roots


def _read_cgroup_memory(cgroup_dir: Path) -> int | None:
    try:
        raw = (cgroup_dir / "memory.current").read_text().strip()
        if raw.isdigit():
            return int(raw)
    except OSError:
        pass
    return None


def _read_cgroup_cpu_usec(cgroup_dir: Path) -> int | None:
    try:
        for line in (cgroup_dir / "cpu.stat").read_text().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == "usage_usec" and parts[1].isdigit():
                return int(parts[1])
    except OSError:
        pass
    return None


def _is_cgroup_frozen(cgroup_dir: Path) -> bool | None:
    try:
        val = (cgroup_dir / "cgroup.freeze").read_text().strip()
        if val in ("0", "1"):
            return val == "1"
    except OSError:
        pass
    return None


def inspect_instance(
    instance: RunningInstance,
    *,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> InstanceSnapshot:
    """Gather a live process, memory, CPU, and freeze-status snapshot for an instance."""
    cg_dir = _resolve_instance_cgroup(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    pids = get_instance_pids(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    processes: list[ProcessInfo] = []
    for pid in pids:
        info = read_process_info(pid, proc_root=proc_root)
        if info is not None:
            processes.append(info)

    tree = build_process_tree(processes)

    memory_bytes: int | None = None
    cpu_usage_usec: int | None = None
    frozen: bool | None = None

    if cg_dir is not None:
        memory_bytes = _read_cgroup_memory(cg_dir)
        cpu_usage_usec = _read_cgroup_cpu_usec(cg_dir)
        frozen = _is_cgroup_frozen(cg_dir)

    if memory_bytes is None:
        memory_bytes = sum(p.rss_bytes for p in processes)

    if cpu_usage_usec is None and processes:
        try:
            clk_tck = os.sysconf("SC_CLK_TCK")
        except (AttributeError, ValueError, OSError):
            clk_tck = 100
        if clk_tck > 0:
            total_ticks = sum(p.cpu_ticks for p in processes)
            cpu_usage_usec = int(total_ticks * 1_000_000 / clk_tck)

    if frozen is True:
        status = "paused"
    elif frozen is False:
        status = "running"
    elif processes and all(p.state == "T" for p in processes):
        status = "paused"
    else:
        status = "running"

    net_rx_bytes, net_tx_bytes = read_instance_net_bytes(
        instance,
        processes,
        proc_root=proc_root,
    )

    return InstanceSnapshot(
        instance=instance,
        status=status,
        processes=processes,
        process_tree=tree,
        memory_bytes=memory_bytes,
        cpu_usage_usec=cpu_usage_usec,
        net_rx_bytes=net_rx_bytes,
        net_tx_bytes=net_tx_bytes,
    )


def inspect_all_running(
    *,
    prune_stale: bool = True,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> list[InstanceSnapshot]:
    """Return snapshots for all live running sandbox instances."""
    instances = list_running_instances(
        prune_stale=prune_stale,
        running_dir=running_dir,
        proc_root=proc_root,
    )
    snapshots: list[InstanceSnapshot] = []
    for inst in instances:
        prev_cg = inst.cgroup_path
        snap = inspect_instance(inst, proc_root=proc_root, cgroup_root=cgroup_root)
        if inst.cgroup_path and inst.cgroup_path != prev_cg:
            try:
                update_running_instance(inst, running_dir=running_dir)
            except OSError:
                pass
        snapshots.append(snap)
    return snapshots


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


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into human-readable units."""
    val = float(max(0, num_bytes))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num_bytes} B"


def format_byte_rate(bytes_per_sec: float | None, *, pending: str = "-") -> str:
    """Format a live network byte rate (e.g. ``0 B/s``, ``45.2 KiB/s``, ``1.4 MiB/s``)."""
    if bytes_per_sec is None:
        return pending
    val = float(max(0.0, bytes_per_sec))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{val:.1f} {unit}/s" if unit != "B" else f"{int(round(val))} B/s"
        val /= 1024.0
    return f"{int(round(bytes_per_sec))} B/s"


def format_cpu_usec(usec: int | None) -> str:
    """Format cgroup cumulative CPU microseconds."""
    if usec is None:
        return "-"
    secs = usec / 1_000_000.0
    if secs < 60.0:
        return f"{secs:.2f}s"
    mins, rem = divmod(secs, 60.0)
    return f"{int(mins)}m{rem:04.1f}s"


def format_cpu_percent(pct: float | None, *, pending: str = "-") -> str:
    """Format live CPU percentage (e.g. ``14.2%``, ``185.0%``)."""
    if pct is None:
        return pending
    return f"{pct:.1f}%"


def render_process_tree(roots: list[ProcessInfo], *, indent: str = "") -> list[str]:
    """Render a process tree with Unicode box-drawing connectors (sanitized for terminals)."""
    from bui.core.fileutils import sanitize_terminal_text

    lines: list[str] = []

    def _walk(nodes: list[ProcessInfo], prefix: str) -> None:
        for idx, node in enumerate(nodes):
            is_last = idx == len(nodes) - 1
            branch = "└─ " if is_last else "├─ "
            ns_tag = f" (ns:{node.ns_pid})" if node.ns_pid is not None and node.ns_pid != node.pid else ""
            rss_tag = format_bytes(node.rss_bytes) if node.rss_bytes else "-"
            safe_state = sanitize_terminal_text(node.state)
            safe_cmd = sanitize_terminal_text(node.cmdline)
            lines.append(
                f"{prefix}{branch}{node.pid}{ns_tag} [{safe_state}] {rss_tag}  {safe_cmd}"
            )
            child_prefix = prefix + ("   " if is_last else "│  ")
            _walk(node.children, child_prefix)

    _walk(roots, indent)
    return lines
