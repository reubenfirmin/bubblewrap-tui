#!/usr/bin/env python3
"""Live network control daemon running inside pasta's user+net namespace.

Runs outside the inner ``bwrap --unshare-user --disable-userns`` sandbox so
it retains ``CAP_NET_ADMIN`` for live ``iptables``/``ip6tables`` updates and
can signal ``SIGHUP`` to the sandbox DNS proxy, while its Unix control socket
(mode 0600 on the host) is never mounted inside ``bwrap``.

Pure Python stdlib only so it can be launched directly with ``python3`` inside
the pasta wrapper script.
"""

from __future__ import annotations

import argparse
import array
from concurrent.futures import ThreadPoolExecutor
import hmac
import ipaddress
import json
import os
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

SO_MARK = 36  # Linux SOL_SOCKET SO_MARK (requires CAP_NET_ADMIN in netns)
PORT_FORWARD_MARK = 0x54  # Kernel-enforced mark for trusted host port-forwarder dials
KILLSWITCH_CHAIN = "BUI_KILLSWITCH"
DNS_ALLOW_CHAIN = "BUI_DNS_ALLOW"
DNS_DENY_CHAIN = "BUI_DNS_DENY"
MAX_DIAL_WORKERS = 16
MAX_PENDING_DIALS = 32
MAX_REQUEST_WORKERS = 8
MAX_PENDING_REQUESTS = 32
CONTROL_READ_DEADLINE_SECONDS = 2.0


def _blacklist_covers_default_route(cidrs: Sequence[str]) -> bool:
    """Return True if ``cidrs`` collectively cover ``0.0.0.0/0`` and/or ``::/0`` (#357)."""
    v4_nets: list[ipaddress.IPv4Network] = []
    v6_nets: list[ipaddress.IPv6Network] = []
    for raw in cidrs:
        text = str(raw).strip()
        if not text:
            continue
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            continue
        if isinstance(net, ipaddress.IPv4Network):
            v4_nets.append(net)
        else:
            v6_nets.append(net)
    if v4_nets and any(n.prefixlen == 0 for n in ipaddress.collapse_addresses(v4_nets)):
        return True
    if v6_nets and any(n.prefixlen == 0 for n in ipaddress.collapse_addresses(v6_nets)):
        return True
    return False


def _should_suppress_upstream_dns(
    ip_mode: str,
    ip_cidrs: Sequence[str],
    dns_mode: str,
) -> bool:
    """Match ``iptables.should_suppress_upstream_dns`` to block DNS tunneling (#357)."""
    if dns_mode == "whitelist":
        return False
    if ip_mode == "whitelist":
        return True
    if ip_mode == "blacklist":
        return _blacklist_covers_default_route(ip_cidrs)
    return False


def _load_auth_token_file(token_path: Path) -> str:
    """Read per-instance control token directly from ``token_path`` with strict mode/UID checks (#367)."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(str(token_path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Control auth token path is not a regular file: {token_path}")
        if st.st_uid != os.getuid():
            raise ValueError(
                f"Control auth token file owned by uid {st.st_uid} (expected {os.getuid()}): {token_path}"
            )
        if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise ValueError(
                f"Control auth token file has permissive mode {oct(stat.S_IMODE(st.st_mode))}: {token_path}"
            )
        if st.st_size > 4096:
            raise ValueError(f"Control auth token file exceeds 4096 bytes: {token_path}")
        raw = os.read(fd, 4097)
    finally:
        os.close(fd)
    if len(raw) > 4096:
        raise ValueError(f"Control auth token file exceeds 4096 bytes: {token_path}")
    token = raw.decode("utf-8", errors="strict").strip()
    if not token:
        raise ValueError(f"Control auth token file is empty: {token_path}")
    return token


def _write_ready_file_atomic(ready_path: Path) -> None:
    """Atomically publish control_server readiness marker after socket bind/listen (#365)."""
    ready_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = ready_path.parent / f".{ready_path.name}.{os.getpid()}.tmp"
    flags = os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        os.write(fd, b"ready\n")
    finally:
        os.close(fd)
    try:
        os.replace(tmp_path, ready_path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


_REAL_OS_KILL = os.kill


def _parse_pid_token(raw: str) -> tuple[int, int | None]:
    """Parse ``<pid>`` or ``<pid>:<starttime>`` from a DNS proxy PID file (#191)."""
    token = raw.strip()
    if ":" in token:
        pid_s, start_s = token.split(":", 1)
        if not pid_s.isdigit() or not start_s.isdigit():
            raise ValueError(f"Invalid PID identity token: {raw!r}")
        pid, start = int(pid_s), int(start_s)
        if pid <= 0 or start < 0:
            raise ValueError(f"Invalid PID identity token: {raw!r}")
        return pid, start
    if not token.isdigit():
        raise ValueError(f"Invalid PID: {raw!r}")
    pid = int(token)
    if pid <= 0:
        raise ValueError(f"Invalid PID: {raw!r}")
    return pid, None


def _read_pid_starttime(pid: int) -> int | None:
    """Read Linux ``/proc/<pid>/stat`` field 22 (``starttime`` in clock ticks)."""
    if pid <= 0:
        return None
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    rparen = stat_text.rfind(")")
    if rparen == -1:
        return None
    fields = stat_text[rparen + 2 :].split()
    if len(fields) > 19 and fields[19].isdigit():
        return int(fields[19])
    return None


def _validate_cidr(cidr: str) -> str:
    """Validate an IPv4 or IPv6 address/CIDR before passing to iptables."""
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    return str(net)


_LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")
_LOOPBACK_V6 = ipaddress.ip_network("::1/128")
_PRIVATE_LAN_MARKER_CIDRS = frozenset({
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
})


def _is_ipv6(cidr: str) -> bool:
    return ":" in cidr


def _overlaps_loopback(cidr: str, ipv6: bool) -> bool:
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
        return net.overlaps(_LOOPBACK_V6 if ipv6 else _LOOPBACK_V4)
    except ValueError:
        return False


_VALID_DNS_LABEL_BYTES = frozenset(
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
)


def _normalize_domain_pattern(raw: str) -> str:
    """Normalize and strictly validate a hostname, ``*.domain``, or exact ``=domain`` pattern (#311, #368)."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip().lower()
    if not cleaned or any(c.isspace() for c in cleaned) or "/" in cleaned:
        return ""
    if cleaned.endswith(".."):
        return ""
    if cleaned.endswith("."):
        cleaned = cleaned[:-1]
    if not cleaned or cleaned.startswith("."):
        return ""
    prefix = ""
    if cleaned.startswith("*."):
        prefix = "*."
        body = cleaned[2:]
    elif cleaned.startswith("="):
        prefix = "="
        body = cleaned[1:]
    else:
        body = cleaned
    if not body or body.startswith(".") or "*" in body or "=" in body or ".." in body:
        return ""
    ascii_labels: list[str] = []
    for lbl in body.split("."):
        if not lbl:
            return ""
        if any(ord(ch) > 0x7F for ch in lbl):
            try:
                lbl = lbl.encode("idna").decode("ascii").lower()
            except UnicodeError:
                return ""
        if len(lbl) > 63:
            return ""
        try:
            raw_b = lbl.encode("ascii")
        except UnicodeEncodeError:
            return ""
        if not all(b in _VALID_DNS_LABEL_BYTES for b in raw_b):
            return ""
        ascii_labels.append(lbl)
    norm_body = ".".join(ascii_labels)
    if len(norm_body) > 253:
        return ""
    return f"{prefix}{norm_body}"


def _validate_host(host: Any) -> str:
    if not isinstance(host, str):
        raise ValueError(f"Invalid hostname (expected string): {host!r}")
    raw = host.strip()
    if not raw or any(c.isspace() for c in raw) or "/" in raw:
        raise ValueError(f"Invalid hostname: {host!r}")
    if raw.startswith(".") or ".." in raw:
        raise ValueError(
            f"Invalid hostname pattern {host!r} (leading dots and empty labels are not allowed; use '*.domain')"
        )
    cleaned = _normalize_domain_pattern(raw)
    if not cleaned:
        raise ValueError(f"Invalid hostname pattern: {host!r}")
    return cleaned


def _validate_string_list(
    raw: Any,
    field_name: str,
    validator: Callable[[str], str],
) -> tuple[str, ...]:
    """Validate a JSON list of strings strictly before mutating or writing policy (#266)."""
    if not isinstance(raw, list):
        raise ValueError(f"{field_name} must be a list")
    validated: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"{field_name} entries must be strings (got {type(item).__name__}: {item!r})")
        validated.append(validator(item))
    return tuple(validated)


def _validate_mode_str(raw: Any, field_name: str, allowed: tuple[str, ...]) -> str:
    if not isinstance(raw, str) or raw not in allowed:
        raise ValueError(f"Invalid {field_name}: {raw!r}")
    return raw


def _pattern_covered_by(candidate: str, blocker: str) -> bool:
    """Return True iff every hostname matched by ``candidate`` is also matched by ``blocker``."""
    cand = _normalize_domain_pattern(candidate)
    blk = _normalize_domain_pattern(blocker)
    if not cand or not blk:
        return False
    if cand == blk:
        return True
    if blk.startswith("="):
        return cand == blk
    if cand.startswith("="):
        c_exact = cand[1:]
        if blk.startswith("*."):
            return c_exact.endswith("." + blk[2:])
        return c_exact == blk or c_exact.endswith("." + blk)
    if blk.startswith("*."):
        b_base = blk[2:]
        if cand.startswith("*."):
            c_base = cand[2:]
            return c_base == b_base or c_base.endswith("." + b_base)
        return cand.endswith("." + b_base)
    if cand.startswith("*."):
        c_base = cand[2:]
        return c_base == blk or c_base.endswith("." + blk)
    return cand == blk or cand.endswith("." + blk)


def _patterns_overlap(p1: str, p2: str) -> bool:
    """Return True iff there exists any hostname matched by both ``p1`` and ``p2``."""
    return _pattern_covered_by(p1, p2) or _pattern_covered_by(p2, p1)


def _is_local_netns_address(addr: str) -> bool:
    """Kernel-verified check that ``addr`` belongs to this network namespace.

    Binding a temporary UDP socket without ``IP_FREEBIND`` succeeds only for
    loopback or addresses configured on a local interface inside this netns,
    preventing ``port.dial`` (which carries ``SO_MARK 0x54``) from ever being
    used to reach external IPs. Explicitly rejects multicast, unspecified,
    IPv4-mapped IPv6, and limited broadcast addresses (#316).
    """
    ip = ipaddress.ip_address(addr)
    if (
        ip.is_multicast
        or ip.is_unspecified
        or getattr(ip, "ipv4_mapped", None) is not None
        or str(ip) == "255.255.255.255"
    ):
        return False
    if ip.is_loopback:
        return True
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    probe = socket.socket(family, socket.SOCK_DGRAM)
    try:
        probe.bind((str(ip), 0))
        return True
    except OSError:
        return False
    finally:
        probe.close()


@dataclass(frozen=True)
class _PolicySnapshot:
    """Immutable snapshot of firewall and DNS policy for atomic rollback (#269)."""

    ip_mode: str
    ip_cidrs: tuple[str, ...]
    dns_mode: str
    dns_hosts: tuple[str, ...]
    dns_deny_hosts: tuple[str, ...]


class _FirewallExecutor:
    """Compiles dual-stack rulesets, executes iptables/ip6tables, and tracks killswitch guards (#269)."""

    MAX_LIVE_HISTORY = 256

    def __init__(
        self,
        *,
        iptables_path: str | None = None,
        ip6tables_path: str | None = None,
        is_multicall: bool = False,
        v4_is_multicall: bool | None = None,
        v6_is_multicall: bool | None = None,
        dry_run: bool = False,
        init_cut: bool = False,
    ) -> None:
        self.iptables_path = iptables_path
        self.ip6tables_path = ip6tables_path
        v4_hint = bool(iptables_path and "multi" in os.path.basename(iptables_path))
        v6_hint = bool(ip6tables_path and "multi" in os.path.basename(ip6tables_path))
        if v4_is_multicall is not None:
            self.v4_is_multicall = bool(v4_is_multicall)
        else:
            self.v4_is_multicall = v4_hint if (v4_hint or v6_hint) else bool(is_multicall)
        if v6_is_multicall is not None:
            self.v6_is_multicall = bool(v6_is_multicall)
        else:
            self.v6_is_multicall = v6_hint if (v4_hint or v6_hint) else bool(is_multicall)
        self.is_multicall = bool(self.v4_is_multicall or self.v6_is_multicall)
        self.dry_run = dry_run
        self.applied_commands: list[list[str]] = []
        self.applied_restore_rules: list[tuple[list[str], str]] = []
        self.user_cut: bool = init_cut
        self.cut_fallback: bool = init_cut
        self.cut_by_family: dict[bool, bool] = {f: init_cut for f in self.active_families()}
        self.unknown_cut_families: set[bool] = set()

    def _family_is_multicall(self, ipv6: bool) -> bool:
        return self.v6_is_multicall if ipv6 else self.v4_is_multicall

    def active_families(self) -> list[bool]:
        fams: list[bool] = []
        if self.iptables_path:
            fams.append(False)
        if self.ip6tables_path:
            fams.append(True)
        return fams

    def ipt_cmd(self, ipv6: bool, args: list[str]) -> list[str] | None:
        path = self.ip6tables_path if ipv6 else self.iptables_path
        if not path:
            return None
        tool = "ip6tables" if ipv6 else "iptables"
        base = [path, tool] if self._family_is_multicall(ipv6) else [path]
        return [*base, "-w", "5", *args]

    def ipt_restore_cmd(self, ipv6: bool) -> list[str] | None:
        path = self.ip6tables_path if ipv6 else self.iptables_path
        if not path:
            return None
        restore_name = "ip6tables-restore" if ipv6 else "iptables-restore"
        if self._family_is_multicall(ipv6):
            return [path, restore_name, "-w", "5"]
        sibling = Path(path).with_name(restore_name)
        if sibling.exists():
            return [str(sibling), "-w", "5"]
        found = shutil.which(restore_name)
        return [found, "-w", "5"] if found else None

    def _record_applied_command(self, cmd: list[str]) -> None:
        self.applied_commands.append(cmd)
        if not self.dry_run and len(self.applied_commands) > self.MAX_LIVE_HISTORY:
            del self.applied_commands[: len(self.applied_commands) - self.MAX_LIVE_HISTORY]

    def _record_applied_restore(self, cmd: list[str], ruleset: str) -> None:
        self.applied_restore_rules.append((cmd, ruleset))
        if not self.dry_run and len(self.applied_restore_rules) > self.MAX_LIVE_HISTORY:
            del self.applied_restore_rules[: len(self.applied_restore_rules) - self.MAX_LIVE_HISTORY]

    def run_ipt(self, ipv6: bool, args: list[str], *, check: bool = True) -> None:
        cmd = self.ipt_cmd(ipv6, args)
        if cmd is None:
            return
        self._record_applied_command(cmd)
        if self.dry_run:
            return
        subprocess.run(cmd, check=check, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def run_ipt_restore_cmd(self, cmd: list[str] | None, ruleset: str) -> bool:
        if cmd is None:
            return False
        self._record_applied_restore(cmd, ruleset)
        self._record_applied_command(cmd)
        if self.dry_run:
            return True
        subprocess.run(
            cmd,
            input=ruleset.encode("utf-8"),
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        return True

    def run_ipt_restore(self, ipv6: bool, ruleset: str) -> bool:
        return self.run_ipt_restore_cmd(self.ipt_restore_cmd(ipv6), ruleset)

    @property
    def cut(self) -> bool:
        families = self.active_families()
        if not families:
            return self.cut_fallback
        return all(
            self.cut_by_family.get(f, False) and f not in self.unknown_cut_families
            for f in families
        )

    @cut.setter
    def cut(self, value: bool) -> None:
        val = bool(value)
        self.user_cut = val
        self.cut_fallback = val
        self.unknown_cut_families.clear()
        for f in self.active_families():
            self.cut_by_family[f] = val

    def is_any_family_cut(self) -> bool:
        families = self.active_families()
        if not families:
            return self.cut_fallback
        return (
            any(self.cut_by_family.get(f, False) for f in families)
            or bool(self.unknown_cut_families)
        )

    @property
    def partial_cut(self) -> bool:
        return self.is_any_family_cut() and not self.cut

    def cut_families_dict(self) -> dict[str, str]:
        result: dict[str, str] = {}
        for ipv6 in self.active_families():
            key = "ipv6" if ipv6 else "ipv4"
            if ipv6 in self.unknown_cut_families:
                result[key] = "unknown"
            elif self.cut_by_family.get(ipv6, False):
                result[key] = "cut"
            else:
                result[key] = "open"
        return result

    def has_killswitch_drop_rule(self, ipv6: bool) -> bool:
        """Check whether ``BUI_KILLSWITCH`` currently holds ``-j DROP`` for ``ipv6`` (#196)."""
        if self.dry_run:
            return self.cut_by_family.get(ipv6, False) and ipv6 not in self.unknown_cut_families
        cmd = self.ipt_cmd(ipv6, ["-C", KILLSWITCH_CHAIN, "-j", "DROP"])
        if cmd is None:
            return False
        res = subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        rc = getattr(res, "returncode", 0)
        if rc == 0:
            return True
        if rc == 1:
            return False
        raise subprocess.CalledProcessError(rc, cmd, stderr=getattr(res, "stderr", b""))

    def ensure_family_killswitch_guard(self, ipv6: bool) -> bool:
        """Ensure ``BUI_KILLSWITCH DROP`` exists for ``ipv6`` without flushing first (#196)."""
        try:
            if not self.has_killswitch_drop_rule(ipv6):
                self.run_ipt(ipv6, ["-A", KILLSWITCH_CHAIN, "-j", "DROP"])
            self.cut_by_family[ipv6] = True
            self.unknown_cut_families.discard(ipv6)
            return True
        except Exception:
            self.cut_by_family[ipv6] = False
            self.unknown_cut_families.add(ipv6)
            return False

    def engage_killswitch_guard(self, families: list[bool]) -> bool:
        """Engage ``BUI_KILLSWITCH DROP`` per family with zero gap (#196)."""
        all_ok = True
        for ipv6 in families:
            if not self.ensure_family_killswitch_guard(ipv6):
                all_ok = False
        return all_ok

    def release_killswitch_guard(self, families: list[bool]) -> bool:
        """Flush ``BUI_KILLSWITCH`` per family, recording confirmed/unknown state (#196)."""
        all_ok = True
        for ipv6 in families:
            try:
                self.run_ipt(ipv6, ["-F", KILLSWITCH_CHAIN], check=True)
                self.cut_by_family[ipv6] = False
                self.unknown_cut_families.discard(ipv6)
            except Exception:
                all_ok = False
        return all_ok

    def build_family_rules(
        self,
        ipv6: bool,
        *,
        ip_mode: str,
        effective_ip_cidrs: list[str],
        dns_mode: str,
        dns_proxy_active: bool,
        dns_aliases: list[str],
        host_ports: list[int],
        allow_loopback: bool | None,
        cut_family: bool | None = None,
    ) -> list[list[str]]:
        """Build ordered filter-table rule argument lists matching ``iptables.py``."""
        rules: list[list[str]] = []
        rules.append(["-A", "INPUT", "-j", KILLSWITCH_CHAIN])
        rules.append(["-A", "INPUT", "-i", "lo", "-j", "ACCEPT"])
        if cut_family is None:
            families = self.active_families()
            family_is_cut = (
                (self.cut_by_family.get(ipv6, False) or ipv6 in self.unknown_cut_families)
                if families
                else self.cut_fallback
            )
        else:
            family_is_cut = bool(cut_family)
        if family_is_cut:
            rules.append(["-A", KILLSWITCH_CHAIN, "-j", "DROP"])
        rules.append(["-A", "OUTPUT", "-j", KILLSWITCH_CHAIN])
        if ipv6:
            rules.append(["-A", "OUTPUT", "-p", "icmpv6", "--icmpv6-type", "neighbor-solicitation", "-j", "ACCEPT"])
            rules.append(["-A", "OUTPUT", "-p", "icmpv6", "--icmpv6-type", "neighbor-advertisement", "-j", "ACCEPT"])

        allow_upstream_dns = not _should_suppress_upstream_dns(
            ip_mode, effective_ip_cidrs, dns_mode
        )
        mark_args = ["-m", "mark", "--mark", "0x53"] if dns_proxy_active else []
        for raw_addr in dns_aliases:
            try:
                addr = str(ipaddress.ip_address(str(raw_addr).strip()))
            except ValueError:
                continue
            if _is_ipv6(addr) != ipv6:
                continue
            if allow_upstream_dns:
                for proto in ("udp", "tcp"):
                    rules.append(
                        ["-A", "OUTPUT", "-d", addr, "-p", proto, "--dport", "53", *mark_args, "-j", "ACCEPT"]
                    )
            rules.append(["-A", "OUTPUT", "-d", addr, "-j", "DROP"])

        rules.append(["-A", "OUTPUT", "-m", "mark", "--mark", "0x54", "-j", "ACCEPT"])

        if dns_proxy_active:
            for proto in ("udp", "tcp"):
                rules.append(["-A", "OUTPUT", "-o", "lo", "-p", proto, "--dport", "53", "-j", "ACCEPT"])
            for proto in ("udp", "tcp"):
                rules.append([
                    "-A", "OUTPUT", "-o", "lo", "-p", proto, "--sport", "53",
                    "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT",
                ])
            if allow_upstream_dns:
                for proto in ("udp", "tcp"):
                    rules.append(["-A", "OUTPUT", "-p", proto, "--dport", "53", "-m", "mark", "--mark", "0x53", "-j", "ACCEPT"])

        # Block direct external DNS (:53 without SO_MARK 0x53) and DoT/DoQ (:853)
        # whenever a local DNS proxy, pasta DNS alias, or hostname filter is active.
        if dns_proxy_active or bool(dns_aliases) or dns_mode != "off":
            for proto in ("udp", "tcp"):
                rules.append(["-A", "OUTPUT", "-p", proto, "--dport", "53", "-m", "mark", "!", "--mark", "0x53", "-j", "DROP"])
            for proto in ("tcp", "udp"):
                rules.append(["-A", "OUTPUT", "-p", proto, "--dport", "853", "-j", "DROP"])

        lo_dest = "::1/128" if ipv6 else "127.0.0.1/32"
        for hport in host_ports:
            rules.append(["-A", "OUTPUT", "-o", "lo", "-d", lo_dest, "-p", "tcp", "--dport", str(hport), "-j", "ACCEPT"])

        if dns_proxy_active:
            rules.append(["-A", "OUTPUT", "-j", DNS_DENY_CHAIN])

        family_cidrs = [c for c in effective_ip_cidrs if _is_ipv6(c) == ipv6]
        blocks_loopback = ip_mode == "blacklist" and any(
            _overlaps_loopback(c, ipv6) for c in family_cidrs
        )

        loopback_blocks: list[str] = []
        if ip_mode == "blacklist":
            for cidr in family_cidrs:
                if _overlaps_loopback(cidr, ipv6):
                    loopback_blocks.append(cidr)
                else:
                    rules.append(["-A", "OUTPUT", "-d", cidr, "-j", "DROP"])

        lo_dst = "::1/128" if ipv6 else "127.0.0.0/8"
        lo_net = _LOOPBACK_V6 if ipv6 else _LOOPBACK_V4
        rules.append(["-A", "OUTPUT", "-d", lo_dst, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])

        if allow_loopback is True:
            rules.append(["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"])
        elif allow_loopback is False:
            covers_all_lo = False
            for c in loopback_blocks:
                try:
                    net = ipaddress.ip_network(c, strict=False)
                    if net.version == lo_net.version and lo_net.subnet_of(net):
                        covers_all_lo = True
                        break
                except ValueError:
                    pass
            if not covers_all_lo:
                rules.append(["-A", "OUTPUT", "-d", lo_dst, "-j", "DROP"])

        for cidr in loopback_blocks:
            rules.append(["-A", "OUTPUT", "-d", cidr, "-j", "DROP"])

        if allow_loopback is None and not blocks_loopback:
            rules.append(["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"])

        if ip_mode == "whitelist":
            for cidr in family_cidrs:
                rules.append(["-A", "OUTPUT", "-d", cidr, "-j", "ACCEPT"])

        if dns_mode == "whitelist" and dns_proxy_active:
            rules.append(["-A", "OUTPUT", "-j", DNS_ALLOW_CHAIN])

        if ip_mode == "whitelist" or dns_mode == "whitelist":
            rules.append(["-A", "OUTPUT", "-j", "DROP"])

        return rules

    def build_restore_ruleset(self, family_rules: list[list[str]]) -> str:
        """Render an atomic ``iptables-restore`` / ``ip6tables-restore`` payload."""
        lines = [
            "*filter",
            ":INPUT ACCEPT [0:0]",
            ":FORWARD ACCEPT [0:0]",
            ":OUTPUT ACCEPT [0:0]",
            f":{KILLSWITCH_CHAIN} - [0:0]",
            f":{DNS_ALLOW_CHAIN} - [0:0]",
            f":{DNS_DENY_CHAIN} - [0:0]",
        ]
        for rule_args in family_rules:
            lines.append(" ".join(rule_args))
        lines.append("COMMIT")
        return "\n".join(lines) + "\n"

    def apply_family_rules(
        self,
        ipv6: bool,
        family_rules: list[list[str]],
        *,
        restore_fn: Callable[[bool, str], bool],
        run_ipt_fn: Callable[..., None] | None = None,
    ) -> None:
        ruleset = self.build_restore_ruleset(family_rules)
        if restore_fn(ipv6, ruleset):
            return

        run_ipt = self.run_ipt if run_ipt_fn is None else run_ipt_fn
        # Fail-closed fallback when iptables-restore is unavailable:
        # set OUTPUT policy to DROP and flush OUTPUT BEFORE flushing
        # BUI_KILLSWITCH so no prior ACCEPT rules stay reachable mid-reload (#196).
        run_ipt(ipv6, ["-P", "OUTPUT", "DROP"])
        run_ipt(ipv6, ["-N", KILLSWITCH_CHAIN], check=False)
        run_ipt(ipv6, ["-N", DNS_ALLOW_CHAIN], check=False)
        run_ipt(ipv6, ["-N", DNS_DENY_CHAIN], check=False)
        run_ipt(ipv6, ["-F", "INPUT"])
        run_ipt(ipv6, ["-F", "OUTPUT"])
        run_ipt(ipv6, ["-F", KILLSWITCH_CHAIN])
        run_ipt(ipv6, ["-F", DNS_ALLOW_CHAIN])
        run_ipt(ipv6, ["-F", DNS_DENY_CHAIN])
        for rule_args in family_rules:
            run_ipt(ipv6, rule_args)
        run_ipt(ipv6, ["-P", "OUTPUT", "ACCEPT"])


class _DnsRulesPublisher:
    """Publishes atomic DNS rules files, signals the DNS proxy, and verifies reload acks (#269)."""

    def __init__(
        self,
        *,
        dns_rules_file: Path | None = None,
        dns_pid_file: Path | None = None,
        dry_run: bool = False,
        dns_ack_timeout: float = 2.0,
    ) -> None:
        self.dns_rules_file = dns_rules_file
        self.dns_pid_file = dns_pid_file
        self.dry_run = dry_run
        self.dns_ack_timeout = float(dns_ack_timeout)
        self.generation: int = 0

    def signal_proxy(self, sig: int, *, best_effort: bool = False) -> None:
        """Signal the DNS proxy after verifying its ``<pid>:<starttime>`` identity (#191)."""
        if self.dns_pid_file is None or not self.dns_pid_file.exists():
            if self.dry_run or best_effort:
                return
            raise RuntimeError("DNS proxy PID file is missing; cannot confirm live DNS reload")
        try:
            pid, expected_start = _parse_pid_token(self.dns_pid_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            if self.dry_run or best_effort:
                return
            raise RuntimeError(f"Invalid DNS proxy PID file: {e}") from e

        if not self.dry_run:
            if expected_start is None:
                if best_effort:
                    return
                raise RuntimeError(
                    f"DNS proxy PID file lacks verified starttime token for PID {pid}"
                )
            actual_start = _read_pid_starttime(pid)
            if actual_start is None or actual_start != expected_start:
                if best_effort:
                    return
                raise RuntimeError(
                    f"DNS proxy PID {pid} identity mismatch (process exited or PID reused)"
                )

            pidfd_open = getattr(os, "pidfd_open", None)
            pidfd_send = getattr(signal, "pidfd_send_signal", None)
            if (
                os.kill is _REAL_OS_KILL
                and callable(pidfd_open)
                and callable(pidfd_send)
            ):
                pfd: int | None = None
                try:
                    pfd = int(pidfd_open(pid, 0))
                    # Re-check starttime AFTER pidfd_open to close the PID-reuse race.
                    if _read_pid_starttime(pid) != expected_start:
                        if best_effort:
                            return
                        raise RuntimeError(
                            f"DNS proxy PID {pid} identity changed during signal setup"
                        )
                    pidfd_send(pfd, sig)
                    return
                except OSError as e:
                    if best_effort:
                        return
                    raise RuntimeError(f"Failed to signal DNS proxy (pid={pid}): {e}") from e
                finally:
                    if pfd is not None:
                        try:
                            os.close(pfd)
                        except OSError:
                            pass

        try:
            os.kill(pid, sig)
        except OSError as e:
            if self.dry_run or best_effort:
                return
            raise RuntimeError(f"Failed to signal DNS proxy (pid={pid}): {e}") from e

    def signal_reload(self, expected_generation: int | None = None) -> None:
        if self.dns_rules_file is None:
            return
        self.signal_proxy(signal.SIGHUP)

        if self.dry_run or expected_generation is None:
            return

        ack_path = Path(f"{self.dns_rules_file}.ack")
        expected_str = str(expected_generation)
        deadline = time.monotonic() + self.dns_ack_timeout
        last_seen = ""
        while time.monotonic() < deadline:
            try:
                if ack_path.exists():
                    last_seen = ack_path.read_text(encoding="utf-8").strip()
                    if last_seen == expected_str:
                        return
            except OSError:
                pass
            time.sleep(0.01)
        raise RuntimeError(
            f"DNS proxy reload timed out waiting for generation {expected_str} "
            f"(last acknowledged: {last_seen or 'none'})"
        )

    def write_rules_file(
        self,
        *,
        dns_mode: str,
        ip_mode: str,
        dns_hosts: list[str],
        dns_deny_hosts: list[str],
        effective_cidrs: list[str],
        ip_cidrs: list[str],
        dynamic_host_lan_cidrs: list[str],
    ) -> int | None:
        if self.dns_rules_file is None:
            return None
        self.generation += 1
        gen = self.generation
        self.dns_rules_file.parent.mkdir(parents=True, exist_ok=True)
        blocked_cidrs = list(effective_cidrs) if ip_mode == "blacklist" else []
        if dns_mode == "whitelist" and dynamic_host_lan_cidrs:
            existing_blocked = set(blocked_cidrs)
            for dyn in dynamic_host_lan_cidrs:
                dyn_s = str(dyn).strip()
                if dyn_s and dyn_s not in existing_blocked:
                    blocked_cidrs.append(dyn_s)
                    existing_blocked.add(dyn_s)
        allowed_cidrs = list(ip_cidrs) if ip_mode == "whitelist" else []
        fd, tmp = tempfile.mkstemp(dir=str(self.dns_rules_file.parent), prefix=".dns-rules-")
        try:
            os.fchmod(fd, 0o600)
            payload = json.dumps({
                "generation": gen,
                "mode": dns_mode,
                "ip_mode": ip_mode,
                "hosts": dns_hosts,
                "deny_hosts": dns_deny_hosts,
                "blocked_cidrs": blocked_cidrs,
                "allowed_cidrs": allowed_cidrs,
            }).encode()
            os.write(fd, payload)
            os.close(fd)
            os.replace(tmp, self.dns_rules_file)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            Path(tmp).unlink(missing_ok=True)
            raise
        return gen


class _DnsLogReader:
    """Reads and caches bounded line counts for the DNS proxy JSONL log (#269)."""

    def __init__(self, dns_log_file: Path | None = None) -> None:
        self.dns_log_file = dns_log_file
        self._log_count_cache: tuple[int, int, int] | None = None  # (mtime_ns, size, count)

    def read(self, *, limit: int = 100, since_ts: float = 0.0) -> list[dict[str, Any]]:
        if self.dns_log_file is None or not self.dns_log_file.exists():
            return []
        buf: deque[dict[str, Any]] = deque(maxlen=max(1, min(limit, 2000)))
        try:
            with self.dns_log_file.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(item, dict) and float(item.get("ts", 0.0)) >= since_ts:
                        buf.append(item)
        except OSError:
            return []
        return list(buf)

    def count_lines(self) -> int:
        """Fast cached line count of ``dns_log_file`` without JSON-parsing every entry."""
        if self.dns_log_file is None:
            return 0
        try:
            st = self.dns_log_file.stat()
        except OSError:
            self._log_count_cache = None
            return 0
        if self._log_count_cache is not None:
            cached_mtime, cached_size, cached_count = self._log_count_cache
            if cached_mtime == st.st_mtime_ns and cached_size == st.st_size:
                return cached_count
        try:
            count = 0
            with self.dns_log_file.open("rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    count += chunk.count(b"\n")
            self._log_count_cache = (st.st_mtime_ns, st.st_size, count)
            return count
        except OSError:
            return 0


class _NetnsDialer:
    """Opens ``SO_MARK 0x54``-tagged local TCP connections inside this netns (#269)."""

    def dial_local_port(self, req: dict[str, Any], *, is_cut: bool) -> socket.socket:
        if is_cut:
            raise PermissionError("Sandbox network is cut; refusing port forward dial")

        proto = str(req.get("proto", "tcp")).lower()
        if proto != "tcp":
            raise ValueError(f"Unsupported dial protocol: {proto!r}")

        raw_port = req.get("port")
        if isinstance(raw_port, bool):
            raise ValueError(f"Invalid port: {raw_port!r}")
        port = int(raw_port)
        if not (1 <= port <= 65535):
            raise ValueError(f"Port out of range: {port}")

        raw_addr = str(req.get("addr", "auto")).strip()
        if raw_addr in ("", "auto", "0.0.0.0"):
            candidates = ["127.0.0.1", "::1"]
        elif raw_addr == "::":
            candidates = ["::1", "127.0.0.1"]
        else:
            normalized = str(ipaddress.ip_address(raw_addr))
            if not _is_local_netns_address(normalized):
                raise ValueError(f"Refusing to dial non-local address: {normalized}")
            candidates = [normalized]

        last_err: OSError | None = None
        for target_addr in candidates:
            family = socket.AF_INET6 if ":" in target_addr else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            try:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, SO_MARK, PORT_FORWARD_MARK)
                except OSError:
                    pass
                sock.settimeout(1.5)
                sock.connect((target_addr, port))
                sock.settimeout(None)
                return sock
            except OSError as e:
                sock.close()
                last_err = e

        raise OSError(f"Failed to connect to sandbox port {port}: {last_err}")


class _PolicyTransaction:
    """Single transaction owner for candidate policy apply, ack, commit, and verified rollback (#266, #269).

    Handles BOTH firewall-backed routes and no-firewall/DNS-only routes through one
    unified apply -> DNS publication + ack -> guard release -> verified rollback path.
    Live controller policy fields (``ip_mode``, ``ip_cidrs``, ``dns_mode``,
    ``dns_hosts``, ``dns_deny_hosts``) remain unchanged until the entire transaction
    succeeds.
    """

    def __init__(self, controller: "LiveNetController") -> None:
        self._ctrl = controller

    def apply(
        self,
        candidate: _PolicySnapshot,
        *,
        update_firewall: bool,
        op_name: str,
    ) -> None:
        ctrl = self._ctrl
        prev_state = ctrl._snapshot_policy()
        families = ctrl._firewall.active_families() if update_firewall else []
        orig_cut_map = dict(ctrl._firewall.cut_by_family)
        orig_unknown = set(ctrl._firewall.unknown_cut_families)
        orig_policy_unresolved = ctrl._policy_unresolved
        orig_unresolved_reason = ctrl._policy_unresolved_reason
        orig_unresolved_guard = ctrl._unresolved_guard_active
        open_families = [
            f
            for f in families
            if not orig_cut_map.get(f, False) and f not in orig_unknown
        ]

        ctrl._staged_policy = candidate
        try:
            if families and not ctrl.dry_run and open_families:
                if not ctrl._engage_killswitch_guard(open_families):
                    raise RuntimeError(
                        "Failed to engage killswitch guard on all address families"
                    )
            try:
                if update_firewall and families:
                    ctrl._apply_firewall(
                        families=families,
                        orig_cut_map=orig_cut_map,
                        orig_unknown=orig_unknown,
                    )
                if ctrl.dns_rules_file is not None:
                    ctrl._write_dns_rules_and_reload()
                if families and not ctrl.dry_run and open_families:
                    if not ctrl._release_killswitch_guard(open_families):
                        raise RuntimeError(
                            "Failed to release killswitch guard on all address families"
                        )
            except Exception as apply_err:
                ctrl._staged_policy = prev_state
                fw_rollback_ok = True
                for ipv6 in families:
                    try:
                        ctrl._apply_family_rules(ipv6, keep_cut=True)
                        ctrl._firewall.cut_by_family[ipv6] = True
                        ctrl._firewall.unknown_cut_families.discard(ipv6)
                    except Exception:
                        fw_rollback_ok = False
                        ctrl._firewall.cut_by_family[ipv6] = False
                        ctrl._firewall.unknown_cut_families.add(ipv6)
                dns_rollback_ok = (
                    ctrl._rollback_dns_rules_verified()
                    if ctrl.dns_rules_file is not None
                    else True
                )
                if fw_rollback_ok and dns_rollback_ok:
                    if families and open_families and not ctrl.dry_run:
                        if not ctrl._release_killswitch_guard(open_families):
                            ctrl._mark_policy_unresolved(
                                "Rollback succeeded but releasing killswitch guard failed"
                            )
                            raise RuntimeError(
                                f"Policy update failed ({apply_err}); rollback guard kept active"
                            ) from apply_err
                    for f in families:
                        if f not in open_families:
                            ctrl._firewall.cut_by_family[f] = True
                            ctrl._firewall.unknown_cut_families.discard(f)
                    ctrl._policy_unresolved = orig_policy_unresolved
                    ctrl._policy_unresolved_reason = orig_unresolved_reason
                    ctrl._unresolved_guard_active = orig_unresolved_guard
                    raise
                reason = (
                    "firewall rollback failed"
                    if not fw_rollback_ok
                    else f"DNS policy rollback unacknowledged after failed {op_name}"
                )
                ctrl._mark_policy_unresolved(reason)
                raise RuntimeError(
                    f"{apply_err}; {reason} — policy unresolved, killswitch guard engaged"
                ) from apply_err

            # Commit candidate to live controller state ONLY after apply & ack succeed.
            ctrl._restore_policy(candidate)
        finally:
            ctrl._staged_policy = None


class LiveNetController:
    """Top-level coordinator and RPC router for a single pasta network namespace (#269)."""

    _MAX_LIVE_HISTORY = _FirewallExecutor.MAX_LIVE_HISTORY

    def __init__(
        self,
        *,
        iptables_path: str | None = None,
        ip6tables_path: str | None = None,
        is_multicall: bool = False,
        v4_is_multicall: bool | None = None,
        v6_is_multicall: bool | None = None,
        dns_rules_file: Path | None = None,
        dns_pid_file: Path | None = None,
        dns_log_file: Path | None = None,
        dns_aliases: list[str] | None = None,
        initial_state: dict[str, Any] | None = None,
        dry_run: bool = False,
        dns_ack_timeout: float = 2.0,
    ) -> None:
        state = initial_state or {}
        init_cut = bool(state.get("cut", False))

        self.iptables_path = iptables_path
        self.ip6tables_path = ip6tables_path
        self.dns_rules_file = dns_rules_file
        self.dns_pid_file = dns_pid_file
        self.dns_log_file = dns_log_file
        self.dns_aliases = dns_aliases or []
        self.dry_run = dry_run
        self.dns_ack_timeout = float(dns_ack_timeout)

        self._firewall = _FirewallExecutor(
            iptables_path=iptables_path,
            ip6tables_path=ip6tables_path,
            is_multicall=is_multicall,
            v4_is_multicall=v4_is_multicall,
            v6_is_multicall=v6_is_multicall,
            dry_run=dry_run,
            init_cut=init_cut,
        )
        self.is_multicall = self._firewall.is_multicall
        self.v4_is_multicall = self._firewall.v4_is_multicall
        self.v6_is_multicall = self._firewall.v6_is_multicall
        self._dns_publisher = _DnsRulesPublisher(
            dns_rules_file=dns_rules_file,
            dns_pid_file=dns_pid_file,
            dry_run=dry_run,
            dns_ack_timeout=dns_ack_timeout,
        )
        self._dns_log = _DnsLogReader(dns_log_file=dns_log_file)
        self._dialer = _NetnsDialer()
        self._policy_tx = _PolicyTransaction(self)
        self._state_lock = threading.RLock()

        self.applied_commands = self._firewall.applied_commands
        self.applied_restore_rules = self._firewall.applied_restore_rules

        self._policy_unresolved: bool = False
        self._policy_unresolved_reason: str | None = None
        self._unresolved_guard_active: bool = False
        self._staged_policy: _PolicySnapshot | None = None
        self.ip_mode: str = str(state.get("ip_mode", "off"))
        self.ip_cidrs: list[str] = [str(c) for c in state.get("ip_cidrs", [])]
        self.dynamic_host_lan_cidrs: list[str] = [
            str(c) for c in state.get("dynamic_host_lan_cidrs", [])
        ]
        self.dns_mode: str = str(state.get("dns_mode", "off"))
        self.dns_hosts: list[str] = [
            h for h in (_normalize_domain_pattern(str(x)) for x in state.get("dns_hosts", [])) if h
        ]
        self.dns_deny_hosts: list[str] = [
            h for h in (_normalize_domain_pattern(str(x)) for x in state.get("dns_deny_hosts", [])) if h
        ]
        self.host_ports: list[int] = [
            p
            for p in state.get("host_ports", [])
            if not isinstance(p, bool) and isinstance(p, int) and 1 <= p <= 65535
        ]
        self.static_expose_ports: list[int | str] = list(state.get("expose_ports", []))
        raw_lo = state.get("allow_loopback")
        self.allow_loopback: bool | None = raw_lo if isinstance(raw_lo, bool) else None

    def _snapshot_policy(self) -> _PolicySnapshot:
        return _PolicySnapshot(
            ip_mode=self.ip_mode,
            ip_cidrs=tuple(self.ip_cidrs),
            dns_mode=self.dns_mode,
            dns_hosts=tuple(self.dns_hosts),
            dns_deny_hosts=tuple(self.dns_deny_hosts),
        )

    def _restore_policy(self, snapshot: _PolicySnapshot) -> None:
        self.ip_mode = snapshot.ip_mode
        self.ip_cidrs = list(snapshot.ip_cidrs)
        self.dns_mode = snapshot.dns_mode
        self.dns_hosts = list(snapshot.dns_hosts)
        self.dns_deny_hosts = list(snapshot.dns_deny_hosts)

    def _ipt_restore_cmd(self, ipv6: bool) -> list[str] | None:
        return self._firewall.ipt_restore_cmd(ipv6)

    def _run_ipt(self, ipv6: bool, args: list[str], *, check: bool = True) -> None:
        self._firewall.run_ipt(ipv6, args, check=check)

    def _run_ipt_restore(self, ipv6: bool, ruleset: str) -> bool:
        return self._firewall.run_ipt_restore_cmd(self._ipt_restore_cmd(ipv6), ruleset)

    def _active_policy_for_apply(self) -> _PolicySnapshot:
        """Return the staged transaction candidate if in flight, else committed live state."""
        return self._staged_policy if self._staged_policy is not None else self._snapshot_policy()

    def _effective_ip_cidrs(self, policy: _PolicySnapshot | None = None) -> list[str]:
        """Return ``ip_cidrs`` plus preserved ``dynamic_host_lan_cidrs`` on private blacklists (#195)."""
        eff = policy if policy is not None else self._active_policy_for_apply()
        cidrs = list(eff.ip_cidrs)
        if eff.ip_mode == "blacklist" and self.dynamic_host_lan_cidrs and any(
            str(c).strip().lower() in _PRIVATE_LAN_MARKER_CIDRS for c in cidrs
        ):
            existing_set = {str(c).strip() for c in cidrs}
            for dyn in self.dynamic_host_lan_cidrs:
                dyn_s = str(dyn).strip()
                if dyn_s and dyn_s not in existing_set:
                    cidrs.append(dyn_s)
                    existing_set.add(dyn_s)
        return cidrs

    def _signal_dns_proxy(self, sig: int, *, best_effort: bool = False) -> None:
        self._dns_publisher.signal_proxy(sig, best_effort=best_effort)

    def _write_dns_rules_file(self) -> int | None:
        eff_policy = self._active_policy_for_apply()
        return self._dns_publisher.write_rules_file(
            dns_mode=eff_policy.dns_mode,
            ip_mode=eff_policy.ip_mode,
            dns_hosts=list(eff_policy.dns_hosts),
            dns_deny_hosts=list(eff_policy.dns_deny_hosts),
            effective_cidrs=self._effective_ip_cidrs(eff_policy),
            ip_cidrs=list(eff_policy.ip_cidrs),
            dynamic_host_lan_cidrs=self.dynamic_host_lan_cidrs,
        )

    def _write_dns_rules_and_reload(self) -> None:
        gen = self._write_dns_rules_file()
        self._dns_publisher.signal_reload(expected_generation=gen)

    @property
    def cut(self) -> bool:
        return self._firewall.cut

    @cut.setter
    def cut(self, value: bool) -> None:
        self._firewall.cut = value

    def is_any_family_cut(self) -> bool:
        return self._firewall.is_any_family_cut()

    @property
    def partial_cut(self) -> bool:
        return self._firewall.partial_cut

    def cut_families_dict(self) -> dict[str, str]:
        return self._firewall.cut_families_dict()

    def _rollback_dns_rules_verified(self) -> bool:
        """Restore DNS rules file and require proxy ack (if non-dry-run) (#193, #196)."""
        if self.dns_rules_file is None:
            return True
        try:
            gen = self._write_dns_rules_file()
        except Exception:
            return False
        if self.dry_run or gen is None:
            return True
        try:
            self._dns_publisher.signal_reload(expected_generation=gen)
            return True
        except Exception:
            return False

    def _rollback_dns_rules_best_effort(self) -> None:
        self._rollback_dns_rules_verified()

    def _build_family_rules(self, ipv6: bool, *, cut_family: bool | None = None) -> list[list[str]]:
        eff = self._active_policy_for_apply()
        return self._firewall.build_family_rules(
            ipv6,
            ip_mode=eff.ip_mode,
            effective_ip_cidrs=self._effective_ip_cidrs(eff),
            dns_mode=eff.dns_mode,
            dns_proxy_active=self.dns_rules_file is not None,
            dns_aliases=self.dns_aliases,
            host_ports=self.host_ports,
            allow_loopback=self.allow_loopback,
            cut_family=cut_family,
        )

    def _engage_killswitch_guard(self, families: list[bool]) -> bool:
        return self._firewall.engage_killswitch_guard(families)

    def _release_killswitch_guard(self, families: list[bool]) -> bool:
        return self._firewall.release_killswitch_guard(families)

    def _mark_policy_unresolved(self, reason: str) -> None:
        """Record unresolved policy state and engage guards until verified reconciliation (#193, #196)."""
        self._policy_unresolved = True
        self._policy_unresolved_reason = reason
        self._unresolved_guard_active = True
        families = self._firewall.active_families()
        if not families:
            self._firewall.cut_fallback = True
        elif not self.dry_run:
            self._engage_killswitch_guard(families)
        else:
            for f in families:
                self._firewall.cut_by_family[f] = True
                self._firewall.unknown_cut_families.discard(f)

    def _apply_family_rules(self, ipv6: bool, *, keep_cut: bool) -> None:
        family_rules = self._build_family_rules(ipv6, cut_family=keep_cut)
        self._firewall.apply_family_rules(
            ipv6,
            family_rules,
            restore_fn=self._run_ipt_restore,
            run_ipt_fn=self._run_ipt,
        )

    def _apply_firewall(
        self,
        *,
        families: list[bool] | None = None,
        orig_cut_map: dict[bool, bool] | None = None,
        orig_unknown: set[bool] | None = None,
    ) -> None:
        """Apply staged filter-table rules across active address families (called by ``_PolicyTransaction``)."""
        target_families = families if families is not None else self._firewall.active_families()
        cut_map = orig_cut_map if orig_cut_map is not None else dict(self._firewall.cut_by_family)
        unknown = orig_unknown if orig_unknown is not None else set(self._firewall.unknown_cut_families)
        for ipv6 in target_families:
            fam_keep_cut = (
                cut_map.get(ipv6, False)
                or ipv6 in unknown
                or not self.dry_run
            )
            self._apply_family_rules(ipv6, keep_cut=fam_keep_cut)
            if fam_keep_cut:
                self._firewall.cut_by_family[ipv6] = True
                self._firewall.unknown_cut_families.discard(ipv6)

    def _reconcile_policy(self) -> None:
        """Re-apply current firewall + DNS policy and require verified ack before releasing unresolved guard."""
        families = self._firewall.active_families()
        try:
            for ipv6 in families:
                self._apply_family_rules(ipv6, keep_cut=True)
                self._firewall.cut_by_family[ipv6] = True
                self._firewall.unknown_cut_families.discard(ipv6)
            if self.dns_rules_file is not None:
                self._write_dns_rules_and_reload()
        except Exception as e:
            self._mark_policy_unresolved(f"Policy reconciliation failed: {e}")
            raise RuntimeError(f"Policy reconciliation failed: {e}") from e

        self._policy_unresolved = False
        self._policy_unresolved_reason = None
        self._unresolved_guard_active = False
        if not self._firewall.user_cut and not self.dry_run and families:
            if not self._release_killswitch_guard(families):
                raise RuntimeError("Policy reconciled, but failed to release killswitch guard on all families")

    def _read_dns_log(self, *, limit: int = 100, since_ts: float = 0.0) -> list[dict[str, Any]]:
        return self._dns_log.read(limit=limit, since_ts=since_ts)

    def status_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "cut": self.cut,
            "partial_cut": self.partial_cut,
            "cut_families": self.cut_families_dict(),
            "policy_unresolved": self._policy_unresolved,
            "policy_unresolved_reason": self._policy_unresolved_reason,
            "guard_reason": (
                "policy_unresolved"
                if self._unresolved_guard_active
                else ("user_cut" if self.is_any_family_cut() else "none")
            ),
            "firewall": {
                "ip_mode": self.ip_mode,
                "ip_cidrs": list(self.ip_cidrs),
                "dynamic_host_lan_cidrs": list(self.dynamic_host_lan_cidrs),
            },
            "dns": {
                "mode": self.dns_mode,
                "hosts": list(self.dns_hosts),
                "deny_hosts": list(self.dns_deny_hosts),
                "has_proxy": self.dns_rules_file is not None,
            },
            "ports": {
                "static_expose_ports": list(self.static_expose_ports),
                "host_ports": list(self.host_ports),
            },
            "log_count": self._dns_log.count_lines(),
        }

    def _handle_network_cut(self) -> dict[str, Any]:
        self._firewall.user_cut = True
        families = self._firewall.active_families()
        if not families:
            self._firewall.cut_fallback = True
            return self.status_dict()
        errors: list[str] = []
        for ipv6 in families:
            if not self._firewall.ensure_family_killswitch_guard(ipv6):
                errors.append(f"{'ipv6' if ipv6 else 'ipv4'}: failed to install killswitch guard")
        resp = self.status_dict()
        if errors:
            resp.update({"ok": False, "error": "; ".join(errors)})
        return resp

    def _handle_network_restore(self) -> dict[str, Any]:
        if self._policy_unresolved or self._unresolved_guard_active:
            try:
                self._reconcile_policy()
            except Exception as e:
                resp = self.status_dict()
                resp.update({
                    "ok": False,
                    "error": f"Cannot restore network while policy rollback is unresolved: {e}",
                })
                return resp
        self._firewall.user_cut = False
        if self.is_any_family_cut():
            families = self._firewall.active_families()
            if not families:
                self._firewall.cut_fallback = False
                return self.status_dict()
            errors: list[str] = []
            flushed_families: list[bool] = []
            for ipv6 in families:
                try:
                    self._firewall.run_ipt(ipv6, ["-F", KILLSWITCH_CHAIN], check=True)
                    self._firewall.cut_by_family[ipv6] = False
                    self._firewall.unknown_cut_families.discard(ipv6)
                    flushed_families.append(ipv6)
                except Exception as e:
                    errors.append(f"{'ipv6' if ipv6 else 'ipv4'}: {e}")
            if errors:
                if flushed_families:
                    self._engage_killswitch_guard(flushed_families)
                resp = self.status_dict()
                resp.update({
                    "ok": False,
                    "error": f"Failed to restore network: {'; '.join(errors)}",
                })
                return resp
        return self.status_dict()

    def _handle_firewall_reload(self, req: dict[str, Any]) -> dict[str, Any]:
        mode = _validate_mode_str(req.get("ip_mode", "off"), "ip_mode", ("off", "whitelist", "blacklist"))
        validated = _validate_string_list(req.get("ip_cidrs", []), "ip_cidrs", _validate_cidr)
        prev = self._snapshot_policy()
        candidate = _PolicySnapshot(
            ip_mode=mode,
            ip_cidrs=validated,
            dns_mode=prev.dns_mode,
            dns_hosts=prev.dns_hosts,
            dns_deny_hosts=prev.dns_deny_hosts,
        )
        self._policy_tx.apply(candidate, update_firewall=True, op_name="firewall.reload")
        return self.status_dict()

    def _handle_dns_reload(self, req: dict[str, Any]) -> dict[str, Any]:
        if self.dns_rules_file is None:
            return {"ok": False, "error": "DNS proxy is not active for this instance"}
        mode = _validate_mode_str(req.get("mode", "off"), "dns mode", ("off", "whitelist", "blacklist"))
        # Strictly reject non-string elements in both lists before mutating or writing (#266)
        new_hosts = _validate_string_list(req.get("hosts", []), "hosts", _validate_host)
        new_deny = _validate_string_list(req.get("deny_hosts", []), "deny_hosts", _validate_host)
        prev = self._snapshot_policy()
        candidate = _PolicySnapshot(
            ip_mode=prev.ip_mode,
            ip_cidrs=prev.ip_cidrs,
            dns_mode=mode,
            dns_hosts=new_hosts,
            dns_deny_hosts=new_deny,
        )
        prev_dns_suppressed = _should_suppress_upstream_dns(
            prev.ip_mode, self._effective_ip_cidrs(prev), prev.dns_mode
        )
        new_dns_suppressed = _should_suppress_upstream_dns(
            candidate.ip_mode, self._effective_ip_cidrs(candidate), candidate.dns_mode
        )
        needs_fw = (
            (prev.dns_mode == "whitelist") != (candidate.dns_mode == "whitelist")
            or prev_dns_suppressed != new_dns_suppressed
        )
        self._policy_tx.apply(candidate, update_firewall=needs_fw, op_name="dns.reload")
        return self.status_dict()

    def _handle_dns_allow(self, req: dict[str, Any]) -> dict[str, Any]:
        if self.dns_rules_file is None:
            return {"ok": False, "error": "DNS proxy is not active for this instance"}
        host = _validate_host(req.get("host", ""))
        prev = self._snapshot_policy()
        new_deny = tuple(h for h in prev.dns_deny_hosts if not _pattern_covered_by(h, host))
        new_hosts = list(prev.dns_hosts)
        if prev.dns_mode == "whitelist":
            if host not in new_hosts:
                new_hosts.append(host)
        elif prev.dns_mode == "blacklist":
            new_hosts = [h for h in new_hosts if not _pattern_covered_by(h, host)]
        candidate = _PolicySnapshot(
            ip_mode=prev.ip_mode,
            ip_cidrs=prev.ip_cidrs,
            dns_mode=prev.dns_mode,
            dns_hosts=tuple(new_hosts),
            dns_deny_hosts=new_deny,
        )
        self._policy_tx.apply(candidate, update_firewall=False, op_name="dns.allow")
        return self.status_dict()

    def _handle_dns_block(self, req: dict[str, Any]) -> dict[str, Any]:
        if self.dns_rules_file is None:
            return {"ok": False, "error": "DNS proxy is not active for this instance"}
        host = _validate_host(req.get("host", ""))
        prev = self._snapshot_policy()
        new_mode = prev.dns_mode
        new_hosts = list(prev.dns_hosts)
        new_deny = list(prev.dns_deny_hosts)
        if prev.dns_mode == "off":
            if prev.ip_mode == "whitelist":
                if host not in new_deny:
                    new_deny.append(host)
            else:
                new_mode = "blacklist"
                new_hosts = [host]
        elif prev.dns_mode == "blacklist":
            if host not in new_hosts:
                new_hosts.append(host)
        elif prev.dns_mode == "whitelist":
            new_hosts = [h for h in new_hosts if not _pattern_covered_by(h, host)]
            if any(_patterns_overlap(host, p) for p in new_hosts):
                if host not in new_deny:
                    new_deny.append(host)
        candidate = _PolicySnapshot(
            ip_mode=prev.ip_mode,
            ip_cidrs=prev.ip_cidrs,
            dns_mode=new_mode,
            dns_hosts=tuple(new_hosts),
            dns_deny_hosts=tuple(new_deny),
        )
        self._policy_tx.apply(candidate, update_firewall=False, op_name="dns.block")
        return self.status_dict()

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        cmd = req.get("cmd")
        try:
            with self._state_lock:
                if cmd == "status":
                    resp = self.status_dict()
                    if req.get("include_log"):
                        limit = int(req.get("limit", 100))
                        since_ts = float(req.get("since_ts", 0.0))
                        resp["entries"] = self._read_dns_log(limit=limit, since_ts=since_ts)
                    return resp

                if cmd == "policy.reconcile":
                    self._reconcile_policy()
                    return self.status_dict()

                if cmd == "network.cut":
                    return self._handle_network_cut()

                if cmd == "network.restore":
                    return self._handle_network_restore()

                if cmd in ("firewall.reload", "dns.reload", "dns.allow", "dns.block") and self._policy_unresolved:
                    return {
                        "ok": False,
                        "error": (
                            f"Policy is unresolved ({self._policy_unresolved_reason}); "
                            "reconcile via policy.reconcile or network.restore before making edits"
                        ),
                    }

                if cmd == "firewall.reload":
                    return self._handle_firewall_reload(req)
                if cmd == "dns.reload":
                    return self._handle_dns_reload(req)
                if cmd == "dns.allow":
                    return self._handle_dns_allow(req)
                if cmd == "dns.block":
                    return self._handle_dns_block(req)

                if cmd == "dns.log":
                    limit = int(req.get("limit", 100))
                    since_ts = float(req.get("since_ts", 0.0))
                    return {"ok": True, "entries": self._read_dns_log(limit=limit, since_ts=since_ts)}

                return {"ok": False, "error": f"Unknown command: {cmd!r}"}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def dial_local_port(self, req: dict[str, Any]) -> socket.socket:
        """Open a TCP connection to a local sandbox listener inside this netns."""
        with self._state_lock:
            is_cut = self.is_any_family_cut()
        return self._dialer.dial_local_port(req, is_cut=is_cut)


def _read_root_mount_identity(pid: int | str) -> tuple[str, str, str, str] | None:
    """Return ``(maj:min, root, fstype, source)`` for the active ``/`` mount of ``pid``."""
    try:
        text = Path(f"/proc/{pid}/mountinfo").read_text(encoding="utf-8")
    except OSError:
        return None
    identity: tuple[str, str, str, str] | None = None
    for line in text.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        lfields = left.split()
        rfields = right.split()
        if len(lfields) >= 5 and len(rfields) >= 2 and lfields[4] == "/":
            identity = (lfields[2], lfields[3], rfields[0], rfields[1])
    return identity


def _read_proc_comm_and_ppid(pid: int) -> tuple[str, int] | None:
    """Read ``(comm, ppid)`` from ``/proc/<pid>/stat``."""
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    lparen = text.find("(")
    rparen = text.rfind(")")
    if lparen == -1 or rparen == -1 or rparen <= lparen:
        return None
    comm = text[lparen + 1 : rparen]
    fields = text[rparen + 2 :].split()
    if len(fields) < 2:
        return None
    try:
        return comm, int(fields[1])
    except ValueError:
        return None


def _has_bwrap_ancestor(pid: int, *, max_depth: int = 64) -> bool:
    """Return True if ``pid`` or any nearby parent process is ``bwrap``."""
    cur = pid
    seen: set[int] = set()
    for _ in range(max_depth):
        if cur <= 1 or cur in seen:
            return False
        seen.add(cur)
        info = _read_proc_comm_and_ppid(cur)
        if info is None:
            return False
        comm, ppid = info
        if comm == "bwrap":
            return True
        cur = ppid
    return False


def _read_bui_cgroup_scopes(pid: int | str) -> set[str] | None:
    """Return ``bui-*.scope`` cgroup path segments for ``pid``, or None if unreadable."""
    try:
        lines = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    scopes: set[str] = set()
    for line in lines:
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        for seg in parts[2].split("/"):
            if seg.startswith("bui-") and seg.endswith(".scope"):
                scopes.add(seg)
    return scopes


def _in_unprivileged_userns() -> bool:
    """Return True when running inside an unprivileged user namespace (e.g. ``pasta``)."""
    try:
        lines = Path("/proc/self/uid_map").read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    for line in lines:
        parts = line.split()
        if len(parts) >= 3:
            try:
                inside_id, outside_id = int(parts[0]), int(parts[1])
            except ValueError:
                continue
            if inside_id == 0 and outside_id != 0:
                return True
    return False


def _verify_control_peer(conn: socket.socket) -> bool:
    """Fail-closed ``SO_PEERCRED`` + namespace/bwrap verification for control clients (#308).

    - Rejects connections if ``SO_PEERCRED`` is unavailable or peer UID mismatches.
    - When ``control_server.py`` runs inside ``pasta``'s nested PID+user namespace,
      host clients (``bui net``, ``port_forwarder.py``) have ``pid == 0`` and
      ``uid == os.getuid()``, while the inner ``bwrap`` sandbox has ``pid > 0``
      in a child userns with a ``tmpfs /newroot`` and ``bwrap`` ancestor.
    - In the host PID namespace (e.g. unit tests), ``pid == 0`` is rejected and
      ``pid > 0`` peers must share our userns, root mount, and have no ``bwrap`` ancestor.
    """
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is None:
        return False
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        pid, uid, _gid = struct.unpack("3i", creds)
    except OSError:
        return False
    if uid != os.getuid() or pid < 0:
        return False
    if pid == 0:
        return _in_unprivileged_userns()

    try:
        self_userns = os.readlink("/proc/self/ns/user")
    except OSError:
        return False
    try:
        peer_userns = os.readlink(f"/proc/{pid}/ns/user")
    except OSError:
        return False
    if peer_userns != self_userns:
        return False

    self_root = _read_root_mount_identity("self")
    if self_root is None:
        return False
    peer_root = _read_root_mount_identity(pid)
    if peer_root is None or peer_root != self_root:
        return False

    if _has_bwrap_ancestor(pid):
        return False

    peer_scopes = _read_bui_cgroup_scopes(pid)
    self_scopes = _read_bui_cgroup_scopes("self") or set()
    if peer_scopes is not None and (peer_scopes - self_scopes):
        return False

    return True


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return True
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _handle_dial_connection(
    conn: socket.socket,
    controller: LiveNetController,
    req: dict[str, Any],
    sem: threading.Semaphore | None = None,
) -> None:
    """Handle a ``port.dial`` request off the main accept loop and pass the FD via SCM_RIGHTS."""
    backend: socket.socket | None = None
    try:
        backend = controller.dial_local_port(req)
        payload = (json.dumps({"ok": True}) + "\n").encode("utf-8")
        ancdata = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [backend.fileno()]))]
        conn.sendmsg([payload], ancdata)
    except Exception as e:
        try:
            conn.sendall((json.dumps({"ok": False, "error": str(e)}) + "\n").encode("utf-8"))
        except OSError:
            pass
    finally:
        if backend is not None:
            try:
                backend.close()
            except OSError:
                pass
        try:
            conn.close()
        except OSError:
            pass
        if sem is not None:
            sem.release()


def _detach_daemon_session() -> None:
    """Detach daemon into its own session with ``/dev/null`` stdio and ``SIGINT`` ignored (#307)."""
    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    except (OSError, ValueError, AttributeError):
        pass
    try:
        os.setsid()
    except PermissionError:
        pass
    try:
        devnull = os.open(os.devnull, os.O_RDWR)
        try:
            for fd in (0, 1, 2):
                os.dup2(devnull, fd)
        finally:
            if devnull > 2:
                os.close(devnull)
    except OSError:
        pass


def _try_send_json_and_close(conn: socket.socket, resp: dict[str, Any]) -> None:
    """Best-effort non-blocking JSON error write + close so slow peers never stall accept() (#367)."""
    try:
        conn.setblocking(False)
        conn.send((json.dumps(resp) + "\n").encode("utf-8"))
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _execute_control_request(
    conn: socket.socket,
    controller: LiveNetController,
    req: dict[str, Any],
    req_sem: threading.Semaphore,
) -> None:
    """Execute one authenticated, already-parsed control request off the accept loop (#367)."""
    try:
        resp = controller.handle_request(req)
        try:
            conn.settimeout(2.0)
            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
        except OSError:
            pass
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass
        req_sem.release()


def _dispatch_control_line(
    conn: socket.socket,
    line: str,
    controller: LiveNetController,
    *,
    auth_token: str | None,
    dial_sem: threading.Semaphore,
    dial_pool: ThreadPoolExecutor,
    req_sem: threading.Semaphore,
    req_pool: ThreadPoolExecutor,
) -> None:
    """Validate JSON & auth immediately, then dispatch complete control requests (#367)."""
    if not line:
        try:
            conn.close()
        except OSError:
            pass
        return
    try:
        req = json.loads(line)
    except json.JSONDecodeError as e:
        _try_send_json_and_close(conn, {"ok": False, "error": f"Invalid JSON: {e}"})
        return

    if auth_token is not None:
        req_token = req.get("auth_token") if isinstance(req, dict) else None
        if not isinstance(req_token, str) or not hmac.compare_digest(req_token, auth_token):
            _try_send_json_and_close(conn, {"ok": False, "error": "Unauthorized control request"})
            return

    try:
        conn.setblocking(True)
    except OSError:
        try:
            conn.close()
        except OSError:
            pass
        return

    req_dict = req if isinstance(req, dict) else {}
    if req_dict.get("cmd") == "port.dial":
        if not dial_sem.acquire(blocking=False):
            _try_send_json_and_close(conn, {"ok": False, "error": "Too many concurrent port dial requests"})
            return
        try:
            dial_pool.submit(_handle_dial_connection, conn, controller, req_dict, dial_sem)
        except Exception:
            dial_sem.release()
            try:
                conn.close()
            except OSError:
                pass
        return

    if not req_sem.acquire(blocking=False):
        _try_send_json_and_close(conn, {"ok": False, "error": "Too many concurrent control requests"})
        return
    try:
        req_pool.submit(_execute_control_request, conn, controller, req_dict, req_sem)
    except Exception:
        req_sem.release()
        try:
            conn.close()
        except OSError:
            pass


def serve_control_socket(
    socket_path: Path,
    controller: LiveNetController,
    *,
    watch_pid: int = 0,
    cleanup_dir: Path | None = None,
    max_dial_workers: int = MAX_DIAL_WORKERS,
    max_pending_dials: int = MAX_PENDING_DIALS,
    max_request_workers: int = MAX_REQUEST_WORKERS,
    max_pending_requests: int = MAX_PENDING_REQUESTS,
    request_read_timeout: float = CONTROL_READ_DEADLINE_SECONDS,
    ignore_sigint: bool = False,
    auth_token: str | None = None,
    auth_token_file: Path | None = None,
    ready_file: Path | None = None,
    stop_event: threading.Event | None = None,
) -> None:
    """Bind ``socket_path`` (mode 0600) and serve JSON-line requests until ``watch_pid`` exits.

    Incoming request lines are read non-blockingly in the ``select()`` loop with
    an absolute accept-time deadline so Slowloris or queued peers never occupy
    request workers or starve authenticated ``network.cut`` commands (#367).
    """
    encoded_sock = os.fsencode(str(socket_path))
    if len(encoded_sock) > 104:
        raise ValueError(
            f"Control socket path exceeds Linux AF_UNIX 104-byte limit "
            f"({len(encoded_sock)} bytes): {socket_path}"
        )

    socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    socket_path.unlink(missing_ok=True)

    old_umask = os.umask(0o177)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(str(socket_path))
        os.chmod(socket_path, 0o600)
        srv.listen(64)
        srv.setblocking(False)
    finally:
        os.umask(old_umask)

    if ready_file is not None:
        _write_ready_file_atomic(ready_file)

    running = True

    def _stop(*_args) -> None:
        nonlocal running
        running = False

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _stop)
        if ignore_sigint:
            signal.signal(signal.SIGINT, signal.SIG_IGN)
        else:
            signal.signal(signal.SIGINT, _stop)

    dial_sem = threading.Semaphore(max(1, max_pending_dials))
    dial_pool = ThreadPoolExecutor(max_workers=max(1, max_dial_workers))
    req_sem = threading.Semaphore(max(1, max_pending_requests))
    req_pool = ThreadPoolExecutor(max_workers=max(1, max_request_workers))

    max_pending = max(1, max_pending_requests)
    read_budget = max(0.05, float(request_read_timeout))
    max_line_bytes = 65536
    pending: dict[socket.socket, tuple[bytearray, float]] = {}

    def _close_pending(c: socket.socket) -> None:
        pending.pop(c, None)
        try:
            c.close()
        except OSError:
            pass

    def _sweep_expired(now_ts: float) -> None:
        expired = [c for c, (_buf, dl) in pending.items() if now_ts >= dl]
        for c in expired:
            _close_pending(c)

    def _read_pending_socket(sock: socket.socket, now_ts: float) -> None:
        entry = pending.get(sock)
        if entry is None:
            return
        buf, deadline = entry
        if now_ts >= deadline:
            _close_pending(sock)
            return
        try:
            chunk = sock.recv(min(4096, max_line_bytes - len(buf)))
        except BlockingIOError:
            return
        except OSError:
            _close_pending(sock)
            return

        if not chunk:
            pending.pop(sock, None)
            if not buf:
                try:
                    sock.close()
                except OSError:
                    pass
                return
            line = bytes(buf).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
            _dispatch_control_line(
                sock,
                line,
                controller,
                auth_token=auth_token,
                dial_sem=dial_sem,
                dial_pool=dial_pool,
                req_sem=req_sem,
                req_pool=req_pool,
            )
            return

        buf.extend(chunk)
        if b"\n" in buf:
            pending.pop(sock, None)
            line = bytes(buf).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
            _dispatch_control_line(
                sock,
                line,
                controller,
                auth_token=auth_token,
                dial_sem=dial_sem,
                dial_pool=dial_pool,
                req_sem=req_sem,
                req_pool=req_pool,
            )
        elif len(buf) >= max_line_bytes:
            _close_pending(sock)

    def _drain_ready_pending(now_ts: float) -> None:
        if not pending:
            return
        try:
            ready, _, _ = select.select(list(pending.keys()), [], [], 0.0)
        except (InterruptedError, OSError):
            return
        for c in ready:
            _read_pending_socket(c, now_ts)

    try:
        while running and not (stop_event is not None and stop_event.is_set()):
            if watch_pid > 0 and not _pid_alive(watch_pid):
                break

            now = time.monotonic()
            _sweep_expired(now)

            wait_s = 0.25 if stop_event is None else 0.05
            if pending:
                min_rem = min(dl - now for _buf, dl in pending.values())
                wait_s = max(0.0, min(wait_s, min_rem))

            read_list: list[socket.socket] = [srv, *pending.keys()]
            try:
                readable, _, _ = select.select(read_list, [], [], wait_s)
            except (InterruptedError, OSError):
                continue

            now = time.monotonic()
            for sock in readable:
                if sock is srv:
                    accepted_this_tick = 0
                    while accepted_this_tick < max_pending:
                        try:
                            conn, _ = srv.accept()
                        except BlockingIOError:
                            break
                        except OSError:
                            break
                        accepted_this_tick += 1
                        if not _verify_control_peer(conn):
                            try:
                                conn.close()
                            except OSError:
                                pass
                            continue
                        try:
                            conn.setblocking(False)
                        except OSError:
                            try:
                                conn.close()
                            except OSError:
                                pass
                            continue
                        accept_now = time.monotonic()
                        _sweep_expired(accept_now)
                        # Attempt immediate non-blocking read so fast complete requests
                        # (e.g. network.cut) dispatch immediately without being evicted
                        # by slow peers arriving in the same accept burst (#367).
                        pending[conn] = (bytearray(), accept_now + read_budget)
                        _read_pending_socket(conn, accept_now)
                        if len(pending) > max_pending:
                            _drain_ready_pending(accept_now)
                            while len(pending) > max_pending:
                                oldest = min(pending, key=lambda c: pending[c][1])
                                _close_pending(oldest)
                    continue

                _read_pending_socket(sock, now)
    finally:
        for c in list(pending):
            _close_pending(c)
        req_pool.shutdown(wait=False, cancel_futures=True)
        dial_pool.shutdown(wait=False, cancel_futures=True)
        srv.close()
        socket_path.unlink(missing_ok=True)
        if ready_file is not None:
            try:
                ready_file.unlink(missing_ok=True)
            except OSError:
                pass
        if auth_token_file is not None:
            try:
                auth_token_file.unlink(missing_ok=True)
            except OSError:
                pass
        # Clean up DNS proxy child only after verifying its PID identity (#191)
        if controller.dns_pid_file and controller.dns_pid_file.exists():
            controller._signal_dns_proxy(signal.SIGTERM, best_effort=True)
        if cleanup_dir is not None and cleanup_dir.exists():
            import shutil

            shutil.rmtree(cleanup_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="bui live pasta network control server")
    parser.add_argument("--socket", required=True, help="Host Unix socket path")
    parser.add_argument("--watch-pid", type=int, default=0, help="Exit when this PID terminates")
    parser.add_argument("--iptables", default=None)
    parser.add_argument("--ip6tables", default=None)
    parser.add_argument("--multicall", action="store_true")
    parser.add_argument("--v4-multicall", action="store_true")
    parser.add_argument("--v6-multicall", action="store_true")
    parser.add_argument("--rules-file", default=None)
    parser.add_argument("--dns-pid-file", default=None)
    parser.add_argument("--dns-log", default=None)
    parser.add_argument("--init-state", default=None)
    parser.add_argument("--token-file", default=None, help="Private 0600 control auth token file (#367)")
    parser.add_argument("--ready-file", default=None, help="Atomic readiness marker path (#365)")
    parser.add_argument("--cleanup-dir", default=None, help="Temp directory to remove on daemon exit")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--daemon",
        action="store_true",
        help="Detach into a new session, redirect stdio to /dev/null, and ignore SIGINT (#307)",
    )
    parser.add_argument(
        "--allow-unauthenticated-for-tests",
        action="store_true",
        help="Test-only opt-in allowing startup without a per-instance auth_token (never used by managed launches, #343)",
    )
    args = parser.parse_args(argv)

    if args.daemon:
        _detach_daemon_session()

    init_state: dict[str, Any] = {}
    dns_aliases: list[str] = []
    if args.init_state:
        init_path = Path(args.init_state)
        try:
            loaded = json.loads(init_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            print(
                f"bui control_server: refusing to start — failed to read --init-state {init_path}: {e}",
                file=sys.stderr,
            )
            raise SystemExit(2) from e
        finally:
            # Unlink net_state.json immediately after startup load (#367).
            try:
                init_path.unlink(missing_ok=True)
            except OSError:
                pass
        if not isinstance(loaded, dict):
            print(
                f"bui control_server: refusing to start — --init-state {init_path} must be a JSON object",
                file=sys.stderr,
            )
            raise SystemExit(2)
        init_state = loaded
        for entry in init_state.get("dns_aliases", []):
            dns_aliases.append(str(entry))
        if not dns_aliases:
            for pair in init_state.get("dns_servers", []):
                if isinstance(pair, (list, tuple)) and pair:
                    dns_aliases.append(str(pair[0]))

    raw_token_file = args.token_file or init_state.get("auth_token_file")
    auth_token_file = (
        Path(raw_token_file) if isinstance(raw_token_file, str) and raw_token_file.strip() else None
    )
    auth_token: str | None = None
    if auth_token_file is not None:
        try:
            auth_token = _load_auth_token_file(auth_token_file)
        except (OSError, ValueError) as e:
            print(
                f"bui control_server: refusing to start — failed to load auth_token_file: {e}",
                file=sys.stderr,
            )
            raise SystemExit(2) from e

    if auth_token is None and not args.allow_unauthenticated_for_tests:
        print(
            "bui control_server: refusing to start without a valid per-instance auth_token_file",
            file=sys.stderr,
        )
        raise SystemExit(2)

    controller = LiveNetController(
        iptables_path=args.iptables,
        ip6tables_path=args.ip6tables,
        is_multicall=args.multicall,
        v4_is_multicall=True if args.v4_multicall else (False if args.v6_multicall and not args.multicall else None),
        v6_is_multicall=True if args.v6_multicall else (False if args.v4_multicall and not args.multicall else None),
        dns_rules_file=Path(args.rules_file) if args.rules_file else None,
        dns_pid_file=Path(args.dns_pid_file) if args.dns_pid_file else None,
        dns_log_file=Path(args.dns_log) if args.dns_log else None,
        dns_aliases=dns_aliases,
        initial_state=init_state,
        dry_run=args.dry_run,
    )
    try:
        serve_control_socket(
            Path(args.socket),
            controller,
            watch_pid=args.watch_pid,
            cleanup_dir=Path(args.cleanup_dir) if args.cleanup_dir else None,
            ignore_sigint=args.daemon,
            auth_token=auth_token,
            auth_token_file=auth_token_file,
            ready_file=Path(args.ready_file) if args.ready_file else None,
        )
    except (OSError, ValueError) as e:
        print(f"bui control_server: failed to bind/serve control socket: {e}", file=sys.stderr)
        raise SystemExit(2) from e


if __name__ == "__main__":
    main()
