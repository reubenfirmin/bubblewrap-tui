"""Cgroup v2 and ``/proc`` process & network traffic inspection for running sandboxes."""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bui.core.runtime.registry import (
    RunningInstance,
    list_running_instances,
    read_pid_starttime,
    update_running_instance,
    validate_cgroup_dir,
)
from bui.core.runtime.scope import find_scope_cgroup_path


@dataclass
class ProcessInfo:
    """Host and inner-namespace metadata for a single sandboxed process."""

    pid: int
    ppid: int
    name: str
    state: str
    cmdline: str
    ns_pid: int | None = None
    in_inner_pidns: bool = False
    pidns_depth: int = 1
    userns: str | None = None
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


def _is_inner_sandbox_proc(
    proc: ProcessInfo,
    *,
    inner_pids: set[int] | None = None,
) -> bool:
    """Return True if kernel namespaces prove ``proc`` runs inside the inner sandbox (#200, #246).

    Unlike ``comm`` or ``cmdline``, PID namespace depth in ``/proc/<pid>/status``
    and ``/proc/<pid>/ns/user`` inodes are kernel-enforced and cannot be spoofed
    by sandboxed processes.
    """
    if inner_pids is not None:
        return proc.pid in inner_pids
    return proc.in_inner_pidns or proc.pidns_depth >= 2 or (proc.ns_pid is not None and proc.ns_pid != proc.pid)


def read_userns_link(proc_dir: Path) -> str | None:
    """Read the ``ns/user`` symlink target for ``proc_dir`` (e.g. ``user:[4026532200]``)."""
    try:
        return os.readlink(proc_dir / "ns" / "user")
    except OSError:
        return None


def classify_inner_sandbox_pids(
    processes: Sequence[ProcessInfo],
    *,
    proc_root: Path | None = None,
    host_netns: str | None = None,
) -> set[int]:
    """Return host PIDs proven by kernel PID/user namespaces to be inner sandbox payloads (#246).

    Under ``pasta`` (which creates its own PID+user namespace), host-side ``pasta``
    runs at ``pidns_depth == 1``, ``pasta``-layer infrastructure helpers
    (``pasta_bootstrap.py``, ``control_server.py``, ``dns_proxy_script.py``, outer ``bwrap``)
    run at ``pidns_depth == 2`` in ``pasta``'s userns, and inner ``bwrap`` payload
    processes run at ``pidns_depth >= 3`` (or in a nested ``userns`` distinct from
    ``pasta``'s userns when ``--unshare-pid`` is off).
    """
    if not processes:
        return set()

    host_userns: str | None = None
    if proc_root is not None:
        host_userns = read_userns_link(proc_root / "self")

    pasta_procs = [
        p for p in processes
        if p.pidns_depth <= 1
        and not p.in_inner_pidns
        and (host_userns is None or p.userns is None or p.userns == host_userns)
        and is_pasta_proc(p, proc_root=proc_root, host_netns=host_netns)
    ]
    pasta_pids = {p.pid for p in pasta_procs}

    if host_userns is None:
        for p in pasta_procs:
            if p.userns is not None:
                host_userns = p.userns
                break

    has_depth3 = any(p.pidns_depth >= 3 for p in processes)
    pasta_leaders = [
        p for p in processes
        if p.ppid in pasta_pids and p.pidns_depth == 2
    ]

    pasta_userns: str | None = None
    for leader in pasta_leaders:
        if leader.userns is not None and (host_userns is None or leader.userns != host_userns):
            pasta_userns = leader.userns
            break
    if pasta_userns is None and (pasta_procs or has_depth3):
        for p in processes:
            if (
                p.pidns_depth == 2
                and p.userns is not None
                and (host_userns is None or p.userns != host_userns)
                and (
                    p.name == "bwrap"
                    or "pasta_bootstrap.py" in p.cmdline
                    or "control_server.py" in p.cmdline
                    or "dns_proxy_script.py" in p.cmdline
                    or "dns_proxy.py" in p.cmdline
                )
            ):
                pasta_userns = p.userns
                break

    has_pasta_pidns = has_depth3 or bool(pasta_leaders)

    inner: set[int] = set()
    if has_pasta_pidns:
        for p in processes:
            if p.pidns_depth >= 3:
                inner.add(p.pid)
            elif (
                p.pidns_depth == 2
                and pasta_userns is not None
                and p.userns is not None
                and p.userns != pasta_userns
                and (host_userns is None or p.userns != host_userns)
            ):
                inner.add(p.pid)
    else:
        for p in processes:
            if (
                p.in_inner_pidns
                or p.pidns_depth >= 2
                or (p.ns_pid is not None and p.ns_pid != p.pid)
                or (host_userns is not None and p.userns is not None and p.userns != host_userns)
            ):
                inner.add(p.pid)
    return inner


def is_pasta_proc(
    proc: ProcessInfo,
    *,
    proc_root: Path | None = None,
    host_netns: str | None = None,
    inner_pids: set[int] | None = None,
) -> bool:
    """Return True if ``proc`` is the host-side pasta networking helper (#200, #246)."""
    if proc.pidns_depth >= 2 or _is_inner_sandbox_proc(proc, inner_pids=inner_pids):
        return False
    if proc_root is not None and host_netns is not None:
        ns = read_netns_link(proc_root / str(proc.pid))
        if ns is not None and ns != host_netns:
            return False
    if proc.name == "pasta":
        return True
    first = proc.cmdline.split()[0] if proc.cmdline else ""
    return Path(first).name == "pasta" if first else False


def is_dns_proxy_proc(
    proc: ProcessInfo,
    *,
    inner_pids: set[int] | None = None,
) -> bool:
    """Return True if ``proc`` is bui's pasta/host-layer internal DNS proxy helper (#200, #246)."""
    if _is_inner_sandbox_proc(proc, inner_pids=inner_pids):
        return False
    return ("dns_proxy.py" in proc.cmdline or "dns_proxy_script.py" in proc.cmdline) and (
        "bui-net-" in proc.cmdline or "--config" in proc.cmdline
    )


def is_infra_proc(
    proc: ProcessInfo,
    *,
    proc_root: Path | None = None,
    host_netns: str | None = None,
    inner_pids: set[int] | None = None,
) -> bool:
    """Return True if ``proc`` is a host/pasta-layer bui/sandbox infrastructure helper (#200, #246)."""
    if _is_inner_sandbox_proc(proc, inner_pids=inner_pids):
        return False
    if (
        is_pasta_proc(proc, proc_root=proc_root, host_netns=host_netns, inner_pids=inner_pids)
        or is_dns_proxy_proc(proc, inner_pids=inner_pids)
        or proc.name == "bwrap"
    ):
        return True
    return "control_server.py" in proc.cmdline or "pasta_bootstrap.py" in proc.cmdline


def read_netns_link(proc_dir: Path) -> str | None:
    """Read the ``ns/net`` symlink target for ``proc_dir`` (e.g. ``net:[4026531992]``)."""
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
        host_netns = read_netns_link(proc_root / "self")

    inner_pids = classify_inner_sandbox_pids(processes, proc_root=proc_root, host_netns=host_netns)

    # Skip host-side pasta; prefer inner app processes, falling back to infra
    # helpers (control_server.py / dns_proxy_script.py) in the same isolated
    # netns in case an app process sets PR_SET_DUMPABLE=0.
    candidates = sorted(
        (
            p for p in processes
            if not is_pasta_proc(p, proc_root=proc_root, host_netns=host_netns, inner_pids=inner_pids)
        ),
        key=lambda p: (
            0 if not is_infra_proc(p, proc_root=proc_root, host_netns=host_netns, inner_pids=inner_pids) else 1,
            0 if _is_inner_sandbox_proc(p, inner_pids=inner_pids) else 1,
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
        ns = read_netns_link(proc_dir)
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
    in_inner_pidns = False
    pidns_depth = 1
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
                ns_pid = int(vals[-1])
                in_inner_pidns = True
                pidns_depth = len(vals)
            elif len(vals) == 1:
                ns_pid = int(vals[0])
                in_inner_pidns = False
                pidns_depth = 1
        elif line.startswith("VmRSS:"):
            parts = line.split(":", 1)[1].strip().split()
            if parts and parts[0].isdigit():
                rss_bytes = int(parts[0]) * 1024

    userns = read_userns_link(proc_dir)

    cmdline = ""
    try:
        # Cap /proc/<pid>/cmdline reads at 16 KiB so sandboxed argv floods cannot DoS host inspection (#317 / M-20).
        with open(proc_dir / "cmdline", "rb") as f:
            raw_cmd = f.read(16384)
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
        in_inner_pidns=in_inner_pidns,
        pidns_depth=pidns_depth,
        userns=userns,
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
    """Resolve an instance's cgroup v2 directory strictly under ``cgroup_root`` (#203)."""
    if instance.cgroup_path:
        cg_dir = validate_cgroup_dir(instance.cgroup_path, cgroup_root=cgroup_root)
        if cg_dir is not None:
            return cg_dir

    if instance.systemd_unit:
        found = find_scope_cgroup_path(
            instance.systemd_unit,
            pid=instance.root_pid,
            cgroup_root=cgroup_root,
            proc_root=proc_root,
        )
        if found is not None:
            validated = validate_cgroup_dir(found, cgroup_root=cgroup_root)
            if validated is not None:
                instance.cgroup_path = str(validated)
                return validated

    return None


def _resolve_freeze_cgroup(cgroup_dir: Path) -> Path:
    """Return the delegated ``payload`` child cgroup only if populated and non-symlink (#192)."""
    payload = cgroup_dir / "payload"
    freeze_file = payload / "cgroup.freeze"
    procs_file = payload / "cgroup.procs"
    if (
        not payload.is_symlink()
        and payload.is_dir()
        and not freeze_file.is_symlink()
        and freeze_file.exists()
    ):
        try:
            if procs_file.exists() and not procs_file.is_symlink():
                if any(tok.strip().isdigit() for tok in procs_file.read_text().split()):
                    return payload
        except OSError:
            pass
    return cgroup_dir


def get_instance_pids(
    instance: RunningInstance,
    *,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> list[int]:
    """Return exact host PIDs belonging to a running sandbox instance."""
    cg_dir = _resolve_instance_cgroup(instance, proc_root=proc_root, cgroup_root=cgroup_root)
    if cg_dir is not None:
        pids: list[int] = []
        found_procs_file = False
        for procs_file in (cg_dir / "cgroup.procs", cg_dir / "payload" / "cgroup.procs"):
            try:
                if procs_file.exists():
                    found_procs_file = True
                    pids.extend(int(p) for p in procs_file.read_text().split() if p.strip().isdigit())
            except OSError:
                pass
        if found_procs_file:
            return sorted(set(pids))

    # On real /proc, refuse unverified PIDs lacking starttime when no cgroup exists (#314 / M-11).
    require_starttime = proc_root == Path("/proc")
    seeds: list[int] = []
    if instance.root_pid > 0:
        if instance.root_pid_starttime is not None:
            if read_pid_starttime(instance.root_pid, proc_root=proc_root) == instance.root_pid_starttime:
                seeds.append(instance.root_pid)
        elif not require_starttime:
            seeds.append(instance.root_pid)
    if instance.child_pid is not None and instance.child_pid not in seeds:
        if instance.child_pid_starttime is not None:
            if read_pid_starttime(instance.child_pid, proc_root=proc_root) == instance.child_pid_starttime:
                seeds.append(instance.child_pid)
        elif not require_starttime:
            seeds.append(instance.child_pid)
    return sorted(_collect_descendant_pids(seeds, proc_root=proc_root))


def build_process_tree(processes: list[ProcessInfo]) -> list[ProcessInfo]:
    """Build a parent->children tree from a flat list of ProcessInfo objects."""
    by_pid: dict[int, ProcessInfo] = {}
    for proc in processes:
        by_pid[proc.pid] = ProcessInfo(
            pid=proc.pid,
            ppid=proc.ppid,
            name=proc.name,
            state=proc.state,
            cmdline=proc.cmdline,
            ns_pid=proc.ns_pid,
            in_inner_pidns=proc.in_inner_pidns,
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
    """Confirm freeze completion via ``cgroup.events`` (``frozen 1``), falling back to ``cgroup.freeze`` (#191)."""
    events_file = cgroup_dir / "cgroup.events"
    try:
        if events_file.exists():
            for line in events_file.read_text().splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0] == "frozen" and parts[1] in ("0", "1"):
                    return parts[1] == "1"
    except OSError:
        pass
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
        frozen = _is_cgroup_frozen(_resolve_freeze_cgroup(cg_dir))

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

    # Report "paused" only when frozen via cgroup OR ALL live payload/inner-sandbox
    # PIDs are in T/t state so a child forked mid-SIGSTOP never falsely shows as paused (#375).
    # Check net_control_socket BEFORE generic in_inner_pidns: on pasta instances, depth-2
    # infra helpers (control_server.py, dns_proxy_script.py, bwrap) live inside pasta's PID
    # namespace (in_inner_pidns=True) and intentionally remain in state S while depth-3+
    # payload processes are SIGSTOP-paused.
    if instance.net_control_socket:
        host_netns = read_netns_link(proc_root / "self")
        inner_pid_set = classify_inner_sandbox_pids(
            processes, proc_root=proc_root, host_netns=host_netns
        )
        if inner_pid_set:
            payload_procs = [p for p in processes if p.pid in inner_pid_set]
        else:
            non_infra = [
                p
                for p in processes
                if not is_infra_proc(p, proc_root=proc_root, host_netns=host_netns, inner_pids=inner_pid_set)
            ]
            payload_procs = non_infra if non_infra else processes
    else:
        inner_procs = [p for p in processes if p.in_inner_pidns]
        payload_procs = inner_procs if inner_procs else processes

    if frozen is True:
        status = "paused"
    elif payload_procs and all(p.state in ("T", "t") for p in payload_procs):
        status = "paused"
    elif frozen is False:
        status = "running"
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
    strict: bool = False,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> list[InstanceSnapshot]:
    """Return snapshots for all live running sandbox instances."""
    instances = list_running_instances(
        prune_stale=prune_stale,
        strict=strict,
        running_dir=running_dir,
        proc_root=proc_root,
        cgroup_root=cgroup_root,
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
