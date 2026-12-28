"""Tests for sandbox listening port discovery (T21: bui.core.runtime.ports)."""

from __future__ import annotations

import os
import socket
import struct
from pathlib import Path

from bui.core.runtime import (
    InstanceSnapshot,
    ListeningPort,
    ProcessInfo,
    RunningInstance,
    decode_proc_net_address,
    inspect_compartment_ports,
    inspect_instance_ports,
)


def _encode_v4(ip: str, port: int) -> str:
    word = struct.unpack("=I", socket.inet_pton(socket.AF_INET, ip))[0]
    return f"{word:08X}:{port:04X}"


def _encode_v6(ip: str, port: int) -> str:
    words = struct.unpack("=4I", socket.inet_pton(socket.AF_INET6, ip))
    return "".join(f"{w:08X}" for w in words) + f":{port:04X}"


def _proc_net_line(idx: int, local: str, remote: str, state: str, inode: int) -> str:
    return f"  {idx}: {local} {remote} {state} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 00000000 100 0 0 10 0\n"


def _make_proc(
    proc_root: Path,
    pid: int,
    *,
    netns: str | None = None,
    socket_inodes: list[int] | None = None,
    tcp_lines: list[str] | None = None,
    tcp6_lines: list[str] | None = None,
    udp_lines: list[str] | None = None,
    udp6_lines: list[str] | None = None,
    unreadable_fd: bool = False,
) -> None:
    pdir = proc_root / str(pid)
    (pdir / "net").mkdir(parents=True, exist_ok=True)
    if netns is not None:
        (pdir / "ns").mkdir(parents=True, exist_ok=True)
        os.symlink(netns, pdir / "ns" / "net")
    fd_dir = pdir / "fd"
    fd_dir.mkdir(parents=True, exist_ok=True)
    for i, inode in enumerate(socket_inodes or [], start=3):
        os.symlink(f"socket:[{inode}]", fd_dir / str(i))
    if unreadable_fd:
        os.chmod(fd_dir, 0o000)

    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    (pdir / "net" / "tcp").write_text(header + "".join(tcp_lines or []))
    (pdir / "net" / "tcp6").write_text(header + "".join(tcp6_lines or []))
    (pdir / "net" / "udp").write_text(header + "".join(udp_lines or []))
    (pdir / "net" / "udp6").write_text(header + "".join(udp6_lines or []))


class TestProcNetDecoding:
    def test_decode_ipv4_and_ipv6_addresses(self):
        assert decode_proc_net_address(_encode_v4("127.0.0.1", 5173), ipv6=False) == ("127.0.0.1", 5173)
        assert decode_proc_net_address(_encode_v4("0.0.0.0", 8080), ipv6=False) == ("0.0.0.0", 8080)
        assert decode_proc_net_address(_encode_v6("::1", 3000), ipv6=True) == ("::1", 3000)
        assert decode_proc_net_address(_encode_v6("::", 4000), ipv6=True) == ("::", 4000)
        assert decode_proc_net_address("bad", ipv6=False) is None
        assert decode_proc_net_address("0100007F:ZZZZ", ipv6=False) is None


class TestInspectInstancePorts:
    def test_filter_mode_segregates_pasta_host_netns_and_filters_dns_proxy(self, tmp_path):
        proc_root = tmp_path / "proc"
        # Host self netns
        (proc_root / "self" / "ns").mkdir(parents=True)
        os.symlink("net:[1000]", proc_root / "self" / "ns" / "net")

        # PID 100: pasta in HOST netns (has host sshd port 22 — must NOT leak!)
        _make_proc(
            proc_root,
            100,
            netns="net:[1000]",
            socket_inodes=[9001],
            tcp_lines=[_proc_net_line(0, _encode_v4("0.0.0.0", 22), _encode_v4("0.0.0.0", 0), "0A", 9001)],
        )
        # PID 101: internal dns_proxy.py in sandbox netns (127.0.0.1:53 UDP — must be filtered!)
        sandbox_tcp = [
            _proc_net_line(0, _encode_v4("127.0.0.1", 5173), _encode_v4("0.0.0.0", 0), "0A", 5001),
            # Established connection (state 01) must be ignored
            _proc_net_line(1, _encode_v4("127.0.0.1", 54321), _encode_v4("1.1.1.1", 443), "01", 5002),
        ]
        sandbox_tcp6 = [
            _proc_net_line(0, _encode_v6("::", 3000), _encode_v6("::", 0), "0A", 5003),
        ]
        sandbox_udp = [
            _proc_net_line(0, _encode_v4("127.0.0.1", 53), _encode_v4("0.0.0.0", 0), "07", 5053),
            _proc_net_line(1, _encode_v4("0.0.0.0", 8125), _encode_v4("0.0.0.0", 0), "07", 5081),
        ]
        _make_proc(
            proc_root,
            101,
            netns="net:[2000]",
            socket_inodes=[5053],
            tcp_lines=sandbox_tcp,
            tcp6_lines=sandbox_tcp6,
            udp_lines=sandbox_udp,
        )
        # PID 102: node vite server inside bwrap
        _make_proc(
            proc_root,
            102,
            netns="net:[2000]",
            socket_inodes=[5001, 5003],
            tcp_lines=sandbox_tcp,
            tcp6_lines=sandbox_tcp6,
            udp_lines=sandbox_udp,
        )
        # PID 103: statsd UDP listener
        _make_proc(
            proc_root,
            103,
            netns="net:[2000]",
            socket_inodes=[5081],
            tcp_lines=sandbox_tcp,
            tcp6_lines=sandbox_tcp6,
            udp_lines=sandbox_udp,
        )

        inst = RunningInstance(
            instance_id="inst1",
            compartment="dev",
            command=["bash"],
            root_pid=100,
            network_mode="filter",
            net_control_socket=str(tmp_path / "inst1.net.sock"),
        )
        procs = [
            ProcessInfo(pid=100, ppid=1, name="pasta", state="S", cmdline="pasta --config-net", ns_pid=100),
            ProcessInfo(
                pid=101,
                ppid=100,
                name="python3",
                state="S",
                cmdline="python3 /tmp/bui-net-abc/dns_proxy.py",
                ns_pid=101,
            ),
            ProcessInfo(pid=102, ppid=100, name="node", state="S", cmdline="node vite --port 5173", ns_pid=12),
            ProcessInfo(pid=103, ppid=100, name="statsd", state="S", cmdline="statsd", ns_pid=15),
        ]
        snap = InstanceSnapshot(instance=inst, status="running", processes=procs, process_tree=procs, memory_bytes=0)

        ports = inspect_instance_ports(snap, proc_root=proc_root)
        # Newest opened sockets (highest sockfs inode) come first: 5081 > 5003 > 5001
        assert [(p.proto, p.address, p.port, p.process_name, p.pid, p.ns_pid) for p in ports] == [
            ("udp", "0.0.0.0", 8125, "statsd", 103, 15),
            ("tcp6", "::", 3000, "node", 102, 12),
            ("tcp", "127.0.0.1", 5173, "node", 102, 12),
        ]
        assert ports[1].dual_stack is True
        assert ports[1].dial_address == "::1"
        assert ports[2].dial_address == "127.0.0.1"

    def test_full_mode_only_reports_sockets_owned_by_sandbox_processes(self, tmp_path):
        proc_root = tmp_path / "proc"
        (proc_root / "self" / "ns").mkdir(parents=True)
        os.symlink("net:[1000]", proc_root / "self" / "ns" / "net")

        shared_tcp = [
            # Unrelated host sshd socket (inode 7001) — must NOT be shown
            _proc_net_line(0, _encode_v4("0.0.0.0", 22), _encode_v4("0.0.0.0", 0), "0A", 7001),
            # Sandbox python http.server socket (inode 7002) — MUST be shown
            _proc_net_line(1, _encode_v4("127.0.0.1", 8000), _encode_v4("0.0.0.0", 0), "0A", 7002),
        ]
        _make_proc(proc_root, 200, netns="net:[1000]", socket_inodes=[7002], tcp_lines=shared_tcp)

        inst = RunningInstance(
            instance_id="inst2",
            compartment="open",
            command=["python3", "-m", "http.server"],
            root_pid=200,
            network_mode="full",
        )
        procs = [ProcessInfo(pid=200, ppid=1, name="python3", state="S", cmdline="python3 -m http.server", ns_pid=2)]
        snap = InstanceSnapshot(instance=inst, status="running", processes=procs, process_tree=procs, memory_bytes=0)

        ports = inspect_instance_ports(snap, proc_root=proc_root)
        assert len(ports) == 1
        assert ports[0].port == 8000
        assert ports[0].process_name == "python3"
        assert ports[0].network_mode == "full"

    def test_unreadable_fd_still_reports_port_in_isolated_netns(self, tmp_path):
        proc_root = tmp_path / "proc"
        (proc_root / "self" / "ns").mkdir(parents=True)
        os.symlink("net:[1000]", proc_root / "self" / "ns" / "net")

        tcp_lines = [_proc_net_line(0, _encode_v4("127.0.0.1", 9222), _encode_v4("0.0.0.0", 0), "0A", 8888)]
        _make_proc(proc_root, 300, netns="net:[3000]", socket_inodes=[8888], tcp_lines=tcp_lines, unreadable_fd=True)

        inst = RunningInstance(
            instance_id="inst3",
            compartment="browser",
            command=["chromium"],
            root_pid=300,
            network_mode="offline",
        )
        procs = [ProcessInfo(pid=300, ppid=1, name="chromium", state="S", cmdline="chromium", ns_pid=2)]
        snap = InstanceSnapshot(instance=inst, status="running", processes=procs, process_tree=procs, memory_bytes=0)

        try:
            ports = inspect_compartment_ports([snap], proc_root=proc_root)
        finally:
            os.chmod(proc_root / "300" / "fd", 0o700)

        assert len(ports) == 1
        assert ports[0].port == 9222
        assert ports[0].pid is None
        assert ports[0].process_name == "(unknown)"
        assert ports[0].to_dict()["port"] == 9222
