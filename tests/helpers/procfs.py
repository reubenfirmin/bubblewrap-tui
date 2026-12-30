"""Shared fake ``/proc`` builders and live-bwrap availability probes."""

from __future__ import annotations

import os
import shutil
import socket
import struct
import subprocess
from pathlib import Path


def write_fake_proc(
    proc_root: Path,
    *,
    pid: int,
    ppid: int = 1,
    name: str = "agent",
    cmdline: list[str] | None = None,
    ns_pid: int | None = None,
    state: str = "S",
    rss_kb: int = 2048,
    utime: int = 10,
    stime: int = 5,
) -> None:
    """Populate minimal ``/proc/<pid>/{status,cmdline,stat}`` files for unit tests."""
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    nspid_line = f"NSpid:\t{pid}\t{ns_pid}\n" if ns_pid is not None else f"NSpid:\t{pid}\n"
    (pdir / "status").write_text(
        f"Name:\t{name}\n"
        f"State:\t{state} (sleeping)\n"
        f"PPid:\t{ppid}\n"
        f"{nspid_line}"
        f"VmRSS:\t{rss_kb} kB\n"
    )
    argv = cmdline if cmdline is not None else [name]
    (pdir / "cmdline").write_bytes(b"\x00".join(c.encode() for c in argv) + b"\x00")
    (pdir / "stat").write_text(
        f"{pid} ({name}) {state} {ppid} 1 1 0 -1 0 0 0 0 0 {utime} {stime} 0 0 20 0 1 0 0 0 0\n"
    )


def encode_v4(ip: str, port: int) -> str:
    """Encode an IPv4 address + port in Linux ``/proc/net/tcp`` hex format."""
    word = struct.unpack("=I", socket.inet_pton(socket.AF_INET, ip))[0]
    return f"{word:08X}:{port:04X}"


def encode_v6(ip: str, port: int) -> str:
    """Encode an IPv6 address + port in Linux ``/proc/net/tcp6`` hex format."""
    words = struct.unpack("=4I", socket.inet_pton(socket.AF_INET6, ip))
    return "".join(f"{w:08X}" for w in words) + f":{port:04X}"


def proc_net_line(idx: int, local: str, remote: str, state: str, inode: int) -> str:
    """Format one socket row for ``/proc/<pid>/net/{tcp,tcp6,udp,udp6}``."""
    return (
        f"  {idx}: {local} {remote} {state} 00000000:00000000 "
        f"00:00000000 00000000  1000        0 {inode} 1 00000000 100 0 0 10 0\n"
    )


def make_proc_net(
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
    """Create ``/proc/<pid>/{ns/net,fd,net/{tcp,tcp6,udp,udp6}}`` fixture files."""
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


def can_run_live_bwrap(*, require_env: bool = True) -> bool:
    """Return True if live ``bwrap --unshare-user`` works in this environment."""
    if require_env and os.environ.get("BUI_TEST_NETWORK") != "1":
        return False
    if not shutil.which("bwrap"):
        return False
    try:
        res = subprocess.run(
            ["bwrap", "--unshare-user", "--ro-bind", "/", "/", "--", "/bin/true"],
            capture_output=True,
            timeout=5,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
