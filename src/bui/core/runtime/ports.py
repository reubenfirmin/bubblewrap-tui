"""Host-side listening port discovery for running sandbox instances via ``/proc``.

Reads ``/proc/<pid>/net/{tcp,tcp6,udp,udp6}`` and correlates socket inodes via
``/proc/<pid>/fd/*`` across ``InstanceSnapshot.processes`` while carefully
segregating network namespaces so ``pasta`` (which lives in the host network
namespace inside the instance's systemd scope cgroup) never leaks host sockets
into sandbox port lists.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bui.core.runtime.inspector import (
    InstanceSnapshot,
    ProcessInfo,
    classify_inner_sandbox_pids,
    is_dns_proxy_proc,
    is_infra_proc,
    is_pasta_proc,
    read_netns_link,
)

_TCP_LISTEN_STATE = "0A"
_UDP_UNCONNECTED_STATE = "07"


@dataclass(frozen=True)
class ListeningPort:
    """A listening TCP or UDP socket opened inside a running sandbox instance."""

    proto: str  # "tcp", "tcp6", "udp", "udp6"
    address: str  # Normalized IP address ("127.0.0.1", "0.0.0.0", "::1", "::", ...)
    port: int
    inode: int
    instance_id: str
    network_mode: str  # "filter", "audit", "offline", "full"
    pid: int | None = None
    ns_pid: int | None = None
    process_name: str = ""
    cmdline: str = ""
    dual_stack: bool = False

    @property
    def base_proto(self) -> str:
        return "tcp" if self.proto.startswith("tcp") else "udp"

    @property
    def is_ipv6(self) -> bool:
        return self.proto.endswith("6")

    @property
    def dial_address(self) -> str:
        """Concrete target address inside the sandbox netns to connect to."""
        if self.address == "0.0.0.0":
            return "127.0.0.1"
        if self.address == "::":
            return "::1"
        return self.address

    @property
    def display_addr(self) -> str:
        if self.is_ipv6:
            return f"[{self.address}]:{self.port}"
        return f"{self.address}:{self.port}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "proto": self.proto,
            "base_proto": self.base_proto,
            "address": self.address,
            "port": self.port,
            "dial_address": self.dial_address,
            "inode": self.inode,
            "instance_id": self.instance_id,
            "network_mode": self.network_mode,
            "pid": self.pid,
            "ns_pid": self.ns_pid,
            "process_name": self.process_name,
            "cmdline": self.cmdline,
            "dual_stack": self.dual_stack,
        }


def decode_proc_net_address(addr_port_hex: str, *, ipv6: bool) -> tuple[str, int] | None:
    """Decode ``HEX_IP:HEX_PORT`` from ``/proc/net/{tcp,tcp6,udp,udp6}``.

    Linux formats IPv4 addresses as one 32-bit host-endian hex word and IPv6
    addresses as four 32-bit host-endian hex words, while ports are standard
    big-endian hex integers.
    """
    if ":" not in addr_port_hex:
        return None
    ip_hex, port_hex = addr_port_hex.split(":", 1)
    try:
        port = int(port_hex, 16)
    except ValueError:
        return None
    if port < 0 or port > 65535:
        return None

    try:
        if ipv6:
            if len(ip_hex) != 32:
                return None
            words = [int(ip_hex[i : i + 8], 16) for i in range(0, 32, 8)]
            raw = struct.pack("=4I", *words)
            ip_str = socket.inet_ntop(socket.AF_INET6, raw)
        else:
            if len(ip_hex) != 8:
                return None
            word = int(ip_hex, 16)
            raw = struct.pack("=I", word)
            ip_str = socket.inet_ntop(socket.AF_INET, raw)
    except (ValueError, OSError, struct.error):
        return None

    return ip_str, port


def parse_proc_net_file(path: Path, *, proto: str) -> list[tuple[str, int, int]]:
    """Parse a single ``/proc/<pid>/net/{tcp,tcp6,udp,udp6}`` file.

    Returns ``(address, port, inode)`` tuples for listening sockets.
    """
    ipv6 = proto.endswith("6")
    is_tcp = proto.startswith("tcp")
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    results: list[tuple[str, int, int]] = []
    lines = text.splitlines()
    for line in lines[1:]:
        cols = line.split()
        if len(cols) < 10:
            continue
        local_hex = cols[1]
        remote_hex = cols[2]
        state_hex = cols[3].upper()
        inode_str = cols[9]

        if is_tcp:
            if state_hex != _TCP_LISTEN_STATE:
                continue
        else:
            if state_hex != _UDP_UNCONNECTED_STATE:
                continue
            rem = decode_proc_net_address(remote_hex, ipv6=ipv6)
            if rem is None or rem[1] != 0 or rem[0] not in ("0.0.0.0", "::"):
                continue

        decoded = decode_proc_net_address(local_hex, ipv6=ipv6)
        if decoded is None:
            continue
        addr, port = decoded
        if port <= 0:
            continue
        try:
            inode = int(inode_str)
        except ValueError:
            continue
        results.append((addr, port, inode))

    return results


MAX_FDS_PER_PROC = 4096
MAX_TOTAL_FD_SCANS = 32768


def _collect_process_socket_inodes(
    processes: list[ProcessInfo],
    *,
    proc_root: Path,
    host_netns: str | None = None,
    inner_pids: set[int] | None = None,
    has_pasta: bool = True,
    max_fds_per_proc: int = MAX_FDS_PER_PROC,
    max_total_fds: int = MAX_TOTAL_FD_SCANS,
) -> tuple[dict[int, ProcessInfo], set[int]]:
    """Map socket inodes to owning ``ProcessInfo`` and track internal DNS proxy inodes.

    Skips host/pasta-layer ``pasta``, ``control_server.py``, and ``bwrap`` only when
    ``has_pasta`` is True (``filter`` / ``audit`` modes), so sandboxed processes in
    ``full`` / ``offline`` modes with ``unshare_pid=False`` cannot spoof ``comm`` or
    ``cmdline`` to hide listening sockets (#200, #246, #416).
    Streams ``/proc/<pid>/fd`` with strict per-process and total scan caps so a
    sandbox holding huge FD tables cannot DoS host inspection (#317 / M-20).
    """
    if inner_pids is None:
        inner_pids = classify_inner_sandbox_pids(
            processes, proc_root=proc_root, host_netns=host_netns
        )
    inode_to_proc: dict[int, ProcessInfo] = {}
    dns_proxy_inodes: set[int] = set()
    total_scanned = 0

    for proc in sorted(processes, key=lambda p: p.pid):
        if total_scanned >= max_total_fds:
            break
        is_dns_proxy = False
        if has_pasta:
            if is_pasta_proc(proc, proc_root=proc_root, host_netns=host_netns, inner_pids=inner_pids):
                continue
            is_dns_proxy = is_dns_proxy_proc(proc, inner_pids=inner_pids)
            is_other_infra = (not is_dns_proxy) and is_infra_proc(
                proc, proc_root=proc_root, host_netns=host_netns, inner_pids=inner_pids
            )
            if is_other_infra:
                continue

        fd_dir = proc_root / str(proc.pid) / "fd"
        proc_scanned = 0
        try:
            with os.scandir(fd_dir) as entries:
                for entry in entries:
                    if proc_scanned >= max_fds_per_proc or total_scanned >= max_total_fds:
                        break
                    proc_scanned += 1
                    total_scanned += 1
                    try:
                        target = os.readlink(entry.path)
                    except OSError:
                        continue
                    if not (target.startswith("socket:[") and target.endswith("]")):
                        continue
                    inode_part = target[8:-1]
                    if not inode_part.isdigit():
                        continue
                    inode = int(inode_part)
                    if is_dns_proxy:
                        dns_proxy_inodes.add(inode)
                    elif inode not in inode_to_proc:
                        inode_to_proc[inode] = proc
        except OSError:
            continue

    return inode_to_proc, dns_proxy_inodes


def _select_netns_representatives(
    snapshot: InstanceSnapshot,
    *,
    proc_root: Path,
    host_netns: str | None,
    inner_pids: set[int] | None = None,
    has_pasta: bool = True,
) -> list[int]:
    """Choose one host PID per distinct sandbox network namespace to inspect."""
    if inner_pids is None:
        inner_pids = classify_inner_sandbox_pids(
            snapshot.processes, proc_root=proc_root, host_netns=host_netns
        )
    mode = snapshot.instance.network_mode
    non_pasta = (
        [
            p for p in snapshot.processes
            if not is_pasta_proc(p, proc_root=proc_root, host_netns=host_netns, inner_pids=inner_pids)
        ]
        if has_pasta
        else list(snapshot.processes)
    )
    if not non_pasta:
        return []

    if mode == "full":
        # Shared host netns: any single non-infra PID suffices; filtering uses inode ownership.
        app_procs = (
            [
                p for p in non_pasta
                if not is_infra_proc(p, proc_root=proc_root, host_netns=host_netns, inner_pids=inner_pids)
            ]
            if has_pasta
            else non_pasta
        )
        chosen = app_procs[0] if app_procs else non_pasta[0]
        return [chosen.pid]

    # Isolated netns (filter / audit / offline): skip any PID still in host_netns.
    seen_ns: set[str] = set()
    reps: list[int] = []
    fallback_pids: list[int] = []

    # Prefer inner-namespace application processes first
    ordered = sorted(
        non_pasta,
        key=lambda p: (
            0
            if (not has_pasta or not is_infra_proc(p, proc_root=proc_root, host_netns=host_netns, inner_pids=inner_pids))
            else 1,
            0 if p.pid in inner_pids else 1,
            p.pid,
        ),
    )

    for proc in ordered:
        proc_dir = proc_root / str(proc.pid)
        net_dir = proc_dir / "net"
        if not net_dir.exists():
            continue
        ns = read_netns_link(proc_dir)
        if ns is not None:
            if host_netns is not None and ns == host_netns:
                continue
            if ns not in seen_ns:
                seen_ns.add(ns)
                reps.append(proc.pid)
        else:
            # ns/net symlink unreadable (e.g. non-dumpable or minimal fake /proc in tests)
            if (
                not has_pasta
                or not is_infra_proc(proc, proc_root=proc_root, host_netns=host_netns, inner_pids=inner_pids)
                or (proc.pid in inner_pids)
            ):
                fallback_pids.append(proc.pid)

    if not reps and fallback_pids:
        reps.append(fallback_pids[0])
    return reps


def inspect_instance_ports(
    snapshot: InstanceSnapshot,
    *,
    proc_root: Path = Path("/proc"),
    include_udp: bool = True,
) -> list[ListeningPort]:
    """Return all listening ports opened inside ``snapshot``."""
    if not snapshot.processes:
        return []

    host_netns = read_netns_link(proc_root / "self")
    inner_pids = classify_inner_sandbox_pids(
        snapshot.processes, proc_root=proc_root, host_netns=host_netns
    )
    mode = snapshot.instance.network_mode
    has_pasta = mode in ("filter", "filtered", "audit") or bool(snapshot.instance.net_control_socket)
    inode_to_proc, dns_proxy_inodes = _collect_process_socket_inodes(
        snapshot.processes,
        proc_root=proc_root,
        host_netns=host_netns,
        inner_pids=inner_pids,
        has_pasta=has_pasta,
    )
    rep_pids = _select_netns_representatives(
        snapshot,
        proc_root=proc_root,
        host_netns=host_netns,
        inner_pids=inner_pids,
        has_pasta=has_pasta,
    )
    if not rep_pids:
        return []

    protos = ("tcp", "tcp6", "udp", "udp6") if include_udp else ("tcp", "tcp6")
    has_internal_dns = has_pasta and (bool(snapshot.instance.net_control_socket) or bool(dns_proxy_inodes))

    seen_keys: set[tuple[str, str, int, int]] = set()
    ports: list[ListeningPort] = []

    for rep_pid in rep_pids:
        net_dir = proc_root / str(rep_pid) / "net"
        for proto in protos:
            for addr, port, inode in parse_proc_net_file(net_dir / proto, proto=proto):
                if inode in dns_proxy_inodes:
                    continue
                if (
                    has_internal_dns
                    and proto in ("udp", "tcp", "udp6", "tcp6")
                    and addr in ("127.0.0.1", "::1")
                    and port == 53
                ):
                    owner_check = inode_to_proc.get(inode)
                    if owner_check is None or is_dns_proxy_proc(owner_check, inner_pids=inner_pids):
                        continue

                owner = inode_to_proc.get(inode)
                if mode == "full" and owner is None:
                    # Shared host netns: never report unrelated host sockets
                    continue

                dedup_key = (proto, addr, port, inode)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                ports.append(
                    ListeningPort(
                        proto=proto,
                        address=addr,
                        port=port,
                        inode=inode,
                        instance_id=snapshot.instance.instance_id,
                        network_mode=mode,
                        pid=owner.pid if owner else None,
                        ns_pid=owner.ns_pid if owner else None,
                        process_name=owner.name if owner else "(unknown)",
                        cmdline=owner.cmdline if owner else "",
                        dual_stack=(proto in ("tcp6", "udp6") and addr == "::"),
                    )
                )

    # Newest opened sockets first (Linux sockfs inodes increase monotonically).
    ports.sort(key=lambda p: (-p.inode, p.port, p.base_proto, p.address, p.instance_id))
    return ports


def inspect_compartment_ports(
    snapshots: list[InstanceSnapshot],
    *,
    proc_root: Path = Path("/proc"),
    include_udp: bool = True,
) -> list[ListeningPort]:
    """Return listening ports across all running instances (newest sockets first)."""
    all_ports: list[ListeningPort] = []
    for snap in snapshots:
        all_ports.extend(
            inspect_instance_ports(snap, proc_root=proc_root, include_udp=include_udp)
        )
    all_ports.sort(key=lambda p: (-p.inode, p.port, p.base_proto, p.address, p.instance_id))
    return all_ports
