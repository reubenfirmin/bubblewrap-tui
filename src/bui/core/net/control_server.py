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
import ipaddress
import json
import os
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

SO_MARK = 36  # Linux SOL_SOCKET SO_MARK (requires CAP_NET_ADMIN in netns)
PORT_FORWARD_MARK = 0x54  # Kernel-enforced mark for trusted host port-forwarder dials
KILLSWITCH_CHAIN = "BUI_KILLSWITCH"
DNS_ALLOW_CHAIN = "BUI_DNS_ALLOW"
MAX_DIAL_WORKERS = 16
MAX_PENDING_DIALS = 32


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


def _normalize_domain_pattern(raw: str) -> str:
    """Normalize a hostname or ``*.domain`` pattern to lowercase IDNA ASCII (punycode)."""
    cleaned = str(raw).strip().lower().rstrip(".")
    if not cleaned:
        return ""
    wildcard = cleaned.startswith("*.")
    body = cleaned[2:] if wildcard else cleaned
    if not body:
        return ""
    if any(ord(ch) > 0x7F for ch in body):
        try:
            body = body.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            return ""
    return f"*.{body}" if wildcard else body


def _validate_host(host: str) -> str:
    raw = host.strip()
    if not raw or any(c.isspace() for c in raw) or "/" in raw:
        raise ValueError(f"Invalid hostname: {host!r}")
    cleaned = _normalize_domain_pattern(raw)
    if (
        not cleaned
        or any(c.isspace() for c in cleaned)
        or "/" in cleaned
        or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in cleaned)
    ):
        raise ValueError(f"Invalid hostname: {host!r}")
    return cleaned


def _host_matches_pattern(hostname: str, pattern: str) -> bool:
    norm_host = _normalize_domain_pattern(hostname)
    norm_pat = _normalize_domain_pattern(pattern)
    if not norm_host or not norm_pat:
        return False
    if norm_pat.startswith("*."):
        suffix = norm_pat[1:]
        return norm_host.endswith(suffix) and norm_host != suffix[1:]
    return norm_host == norm_pat or norm_host.endswith("." + norm_pat)


def _pattern_covered_by(candidate: str, blocker: str) -> bool:
    """Return True iff every hostname matched by ``candidate`` is also matched by ``blocker``."""
    cand = _normalize_domain_pattern(candidate)
    blk = _normalize_domain_pattern(blocker)
    if not cand or not blk:
        return False
    if cand == blk:
        return True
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
    used to reach external IPs.
    """
    ip = ipaddress.ip_address(addr)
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


class LiveNetController:
    """Handles JSON-line control commands for a single pasta network namespace."""

    def __init__(
        self,
        *,
        iptables_path: str | None = None,
        ip6tables_path: str | None = None,
        is_multicall: bool = False,
        dns_rules_file: Path | None = None,
        dns_pid_file: Path | None = None,
        dns_log_file: Path | None = None,
        dns_aliases: list[str] | None = None,
        initial_state: dict[str, Any] | None = None,
        dry_run: bool = False,
        dns_ack_timeout: float = 2.0,
    ) -> None:
        self.iptables_path = iptables_path
        self.ip6tables_path = ip6tables_path
        self.is_multicall = is_multicall
        self.dns_rules_file = dns_rules_file
        self.dns_pid_file = dns_pid_file
        self.dns_log_file = dns_log_file
        self.dns_aliases = dns_aliases or []
        self.dry_run = dry_run
        self.dns_ack_timeout = float(dns_ack_timeout)
        self.applied_commands: list[list[str]] = []
        self.applied_restore_rules: list[tuple[list[str], str]] = []
        self._log_count_cache: tuple[int, int, int] | None = None  # (mtime_ns, size, count)
        self._dns_generation: int = 0

        state = initial_state or {}
        init_cut = bool(state.get("cut", False))
        self._user_cut: bool = init_cut
        self._cut_fallback: bool = init_cut
        self._cut_by_family: dict[bool, bool] = {f: init_cut for f in self._active_families()}
        self._unknown_cut_families: set[bool] = set()
        self._policy_unresolved: bool = False
        self._policy_unresolved_reason: str | None = None
        self._unresolved_guard_active: bool = False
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
        self.host_ports: list[int] = [int(p) for p in state.get("host_ports", []) if 1 <= int(p) <= 65535]
        self.static_expose_ports: list[int | str] = list(state.get("expose_ports", []))
        raw_lo = state.get("allow_loopback")
        self.allow_loopback: bool | None = raw_lo if isinstance(raw_lo, bool) else None

    def _ipt_cmd(self, ipv6: bool, args: list[str]) -> list[str] | None:
        if ipv6:
            if not self.ip6tables_path:
                return None
            base = [self.ip6tables_path, "ip6tables"] if self.is_multicall else [self.ip6tables_path]
        else:
            if not self.iptables_path:
                return None
            base = [self.iptables_path, "iptables"] if self.is_multicall else [self.iptables_path]
        return [*base, *args]

    def _ipt_restore_cmd(self, ipv6: bool) -> list[str] | None:
        if ipv6:
            if not self.ip6tables_path:
                return None
            if self.is_multicall:
                return [self.ip6tables_path, "ip6tables-restore"]
            sibling = Path(self.ip6tables_path).with_name("ip6tables-restore")
            if sibling.exists():
                return [str(sibling)]
            found = shutil.which("ip6tables-restore")
            return [found] if found else None
        if not self.iptables_path:
            return None
        if self.is_multicall:
            return [self.iptables_path, "iptables-restore"]
        sibling = Path(self.iptables_path).with_name("iptables-restore")
        if sibling.exists():
            return [str(sibling)]
        found = shutil.which("iptables-restore")
        return [found] if found else None

    _MAX_LIVE_HISTORY = 256

    def _record_applied_command(self, cmd: list[str]) -> None:
        self.applied_commands.append(cmd)
        if not self.dry_run and len(self.applied_commands) > self._MAX_LIVE_HISTORY:
            del self.applied_commands[: len(self.applied_commands) - self._MAX_LIVE_HISTORY]

    def _record_applied_restore(self, cmd: list[str], ruleset: str) -> None:
        self.applied_restore_rules.append((cmd, ruleset))
        if not self.dry_run and len(self.applied_restore_rules) > self._MAX_LIVE_HISTORY:
            del self.applied_restore_rules[: len(self.applied_restore_rules) - self._MAX_LIVE_HISTORY]

    def _run_ipt(self, ipv6: bool, args: list[str], *, check: bool = True) -> None:
        cmd = self._ipt_cmd(ipv6, args)
        if cmd is None:
            return
        self._record_applied_command(cmd)
        if self.dry_run:
            return
        subprocess.run(cmd, check=check, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def _run_ipt_restore(self, ipv6: bool, ruleset: str) -> bool:
        cmd = self._ipt_restore_cmd(ipv6)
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

    def _effective_ip_cidrs(self) -> list[str]:
        """Return ``self.ip_cidrs`` plus preserved ``dynamic_host_lan_cidrs`` on private blacklists (#195)."""
        cidrs = list(self.ip_cidrs)
        if self.ip_mode == "blacklist" and self.dynamic_host_lan_cidrs and any(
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

    def _signal_dns_proxy_reload(self, expected_generation: int | None = None) -> None:
        if self.dns_rules_file is None:
            return
        self._signal_dns_proxy(signal.SIGHUP)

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

    def _write_dns_rules_file(self) -> int | None:
        if self.dns_rules_file is None:
            return None
        self._dns_generation += 1
        gen = self._dns_generation
        self.dns_rules_file.parent.mkdir(parents=True, exist_ok=True)
        effective_cidrs = self._effective_ip_cidrs()
        blocked_cidrs = list(effective_cidrs) if self.ip_mode == "blacklist" else []
        if self.dns_mode == "whitelist" and self.dynamic_host_lan_cidrs:
            existing_blocked = set(blocked_cidrs)
            for dyn in self.dynamic_host_lan_cidrs:
                dyn_s = str(dyn).strip()
                if dyn_s and dyn_s not in existing_blocked:
                    blocked_cidrs.append(dyn_s)
                    existing_blocked.add(dyn_s)
        allowed_cidrs = list(self.ip_cidrs) if self.ip_mode == "whitelist" else []
        fd, tmp = tempfile.mkstemp(dir=str(self.dns_rules_file.parent), prefix=".dns-rules-")
        try:
            os.fchmod(fd, 0o600)
            payload = json.dumps({
                "generation": gen,
                "mode": self.dns_mode,
                "ip_mode": self.ip_mode,
                "hosts": self.dns_hosts,
                "deny_hosts": self.dns_deny_hosts,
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

    def _write_dns_rules_and_reload(self) -> None:
        gen = self._write_dns_rules_file()
        self._signal_dns_proxy_reload(expected_generation=gen)

    @property
    def cut(self) -> bool:
        families = self._active_families()
        if not families:
            return self._cut_fallback
        return all(
            self._cut_by_family.get(f, False) and f not in self._unknown_cut_families
            for f in families
        )

    @cut.setter
    def cut(self, value: bool) -> None:
        val = bool(value)
        self._user_cut = val
        self._cut_fallback = val
        self._unknown_cut_families.clear()
        for f in self._active_families():
            self._cut_by_family[f] = val

    def is_any_family_cut(self) -> bool:
        families = self._active_families()
        if not families:
            return self._cut_fallback
        return (
            any(self._cut_by_family.get(f, False) for f in families)
            or bool(self._unknown_cut_families)
        )

    @property
    def partial_cut(self) -> bool:
        return self.is_any_family_cut() and not self.cut

    def cut_families_dict(self) -> dict[str, str]:
        result: dict[str, str] = {}
        for ipv6 in self._active_families():
            key = "ipv6" if ipv6 else "ipv4"
            if ipv6 in self._unknown_cut_families:
                result[key] = "unknown"
            elif self._cut_by_family.get(ipv6, False):
                result[key] = "cut"
            else:
                result[key] = "open"
        return result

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
            self._signal_dns_proxy_reload(expected_generation=gen)
            return True
        except Exception:
            return False

    def _rollback_dns_rules_best_effort(self) -> None:
        self._rollback_dns_rules_verified()

    def _build_family_rules(self, ipv6: bool, *, cut_family: bool | None = None) -> list[list[str]]:
        """Build ordered filter-table rule argument lists matching ``iptables.py``."""
        rules: list[list[str]] = []
        rules.append(["-A", "INPUT", "-j", KILLSWITCH_CHAIN])
        rules.append(["-A", "INPUT", "-i", "lo", "-j", "ACCEPT"])
        if cut_family is None:
            families = self._active_families()
            family_is_cut = (
                (self._cut_by_family.get(ipv6, False) or ipv6 in self._unknown_cut_families)
                if families
                else self._cut_fallback
            )
        else:
            family_is_cut = bool(cut_family)
        if family_is_cut:
            rules.append(["-A", KILLSWITCH_CHAIN, "-j", "DROP"])
        rules.append(["-A", "OUTPUT", "-j", KILLSWITCH_CHAIN])
        if ipv6:
            rules.append(["-A", "OUTPUT", "-p", "icmpv6", "--icmpv6-type", "neighbor-solicitation", "-j", "ACCEPT"])
            rules.append(["-A", "OUTPUT", "-p", "icmpv6", "--icmpv6-type", "neighbor-advertisement", "-j", "ACCEPT"])

        dns_proxy_active = self.dns_rules_file is not None
        allow_upstream_dns = not (self.ip_mode == "whitelist" and self.dns_mode == "off")
        mark_args = ["-m", "mark", "--mark", "0x53"] if dns_proxy_active else []
        for addr in self.dns_aliases:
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
                rules.append([
                    "-A", "OUTPUT", "-o", "lo", "-p", proto, "--sport", "53",
                    "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT",
                ])
            if allow_upstream_dns:
                for proto in ("udp", "tcp"):
                    rules.append(["-A", "OUTPUT", "-p", proto, "--dport", "53", "-m", "mark", "--mark", "0x53", "-j", "ACCEPT"])

        # Block direct external DNS (:53 without SO_MARK 0x53) and DoT/DoQ (:853)
        # whenever a local DNS proxy, pasta DNS alias, or hostname filter is active.
        if dns_proxy_active or bool(self.dns_aliases) or self.dns_mode != "off":
            for proto in ("udp", "tcp"):
                rules.append(["-A", "OUTPUT", "-p", proto, "--dport", "53", "-m", "mark", "!", "--mark", "0x53", "-j", "DROP"])
            for proto in ("tcp", "udp"):
                rules.append(["-A", "OUTPUT", "-p", proto, "--dport", "853", "-j", "DROP"])

        for hport in self.host_ports:
            rules.append(["-A", "OUTPUT", "-o", "lo", "-p", "tcp", "--dport", str(hport), "-j", "ACCEPT"])

        family_cidrs = [c for c in self._effective_ip_cidrs() if _is_ipv6(c) == ipv6]
        blocks_loopback = self.ip_mode == "blacklist" and any(
            _overlaps_loopback(c, ipv6) for c in family_cidrs
        )

        loopback_blocks: list[str] = []
        if self.ip_mode == "blacklist":
            for cidr in family_cidrs:
                if _overlaps_loopback(cidr, ipv6):
                    loopback_blocks.append(cidr)
                else:
                    rules.append(["-A", "OUTPUT", "-d", cidr, "-j", "DROP"])

        lo_dst = "::1/128" if ipv6 else "127.0.0.0/8"
        lo_net = _LOOPBACK_V6 if ipv6 else _LOOPBACK_V4
        rules.append(["-A", "OUTPUT", "-d", lo_dst, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])

        if self.allow_loopback is True:
            rules.append(["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"])
        elif self.allow_loopback is False:
            has_pure_lo = False
            for c in loopback_blocks:
                try:
                    if ipaddress.ip_network(c, strict=False).subnet_of(lo_net):
                        has_pure_lo = True
                        break
                except ValueError:
                    pass
            if not has_pure_lo:
                rules.append(["-A", "OUTPUT", "-d", lo_dst, "-j", "DROP"])

        for cidr in loopback_blocks:
            rules.append(["-A", "OUTPUT", "-d", cidr, "-j", "DROP"])

        if self.allow_loopback is None and not blocks_loopback:
            rules.append(["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"])

        if self.ip_mode == "whitelist":
            for cidr in family_cidrs:
                rules.append(["-A", "OUTPUT", "-d", cidr, "-j", "ACCEPT"])

        if self.dns_mode == "whitelist" and dns_proxy_active:
            rules.append(["-A", "OUTPUT", "-j", DNS_ALLOW_CHAIN])

        if self.ip_mode == "whitelist" or self.dns_mode == "whitelist":
            rules.append(["-A", "OUTPUT", "-j", "DROP"])

        return rules

    def _build_restore_ruleset(self, ipv6: bool, *, cut_family: bool | None = None) -> str:
        """Render an atomic ``iptables-restore`` / ``ip6tables-restore`` payload."""
        lines = [
            "*filter",
            ":INPUT ACCEPT [0:0]",
            ":FORWARD ACCEPT [0:0]",
            ":OUTPUT ACCEPT [0:0]",
            f":{KILLSWITCH_CHAIN} - [0:0]",
            f":{DNS_ALLOW_CHAIN} - [0:0]",
        ]
        for rule_args in self._build_family_rules(ipv6, cut_family=cut_family):
            lines.append(" ".join(rule_args))
        lines.append("COMMIT")
        return "\n".join(lines) + "\n"

    def _active_families(self) -> list[bool]:
        fams: list[bool] = []
        if self.iptables_path:
            fams.append(False)
        if self.ip6tables_path:
            fams.append(True)
        return fams

    def _has_killswitch_drop_rule(self, ipv6: bool) -> bool:
        """Check whether ``BUI_KILLSWITCH`` currently holds ``-j DROP`` for ``ipv6`` (#196)."""
        if self.dry_run:
            return self._cut_by_family.get(ipv6, False) and ipv6 not in self._unknown_cut_families
        cmd = self._ipt_cmd(ipv6, ["-C", KILLSWITCH_CHAIN, "-j", "DROP"])
        if cmd is None:
            return False
        res = subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        rc = getattr(res, "returncode", 0)
        if rc == 0:
            return True
        if rc == 1:
            return False
        raise subprocess.CalledProcessError(rc, cmd, stderr=getattr(res, "stderr", b""))

    def _ensure_family_killswitch_guard(self, ipv6: bool) -> bool:
        """Ensure ``BUI_KILLSWITCH DROP`` exists for ``ipv6`` without flushing first (#196)."""
        try:
            if not self._has_killswitch_drop_rule(ipv6):
                self._run_ipt(ipv6, ["-A", KILLSWITCH_CHAIN, "-j", "DROP"])
            self._cut_by_family[ipv6] = True
            self._unknown_cut_families.discard(ipv6)
            return True
        except Exception:
            self._cut_by_family[ipv6] = False
            self._unknown_cut_families.add(ipv6)
            return False

    def _engage_killswitch_guard(self, families: list[bool]) -> bool:
        """Engage ``BUI_KILLSWITCH DROP`` per family with zero gap, tracking confirmed/unknown state (#196)."""
        all_ok = True
        for ipv6 in families:
            if not self._ensure_family_killswitch_guard(ipv6):
                all_ok = False
        return all_ok

    def _mark_policy_unresolved(self, reason: str) -> None:
        """Record unresolved policy state and engage guards until verified reconciliation (#193, #196)."""
        self._policy_unresolved = True
        self._policy_unresolved_reason = reason
        self._unresolved_guard_active = True
        families = self._active_families()
        if not families:
            self._cut_fallback = True
        elif not self.dry_run:
            self._engage_killswitch_guard(families)
        else:
            for f in families:
                self._cut_by_family[f] = True
                self._unknown_cut_families.discard(f)

    def _release_killswitch_guard(self, families: list[bool]) -> bool:
        """Flush ``BUI_KILLSWITCH`` per family, recording confirmed/unknown state (#196)."""
        all_ok = True
        for ipv6 in families:
            try:
                self._run_ipt(ipv6, ["-F", KILLSWITCH_CHAIN], check=True)
                self._cut_by_family[ipv6] = False
                self._unknown_cut_families.discard(ipv6)
            except Exception:
                all_ok = False
        return all_ok

    def _apply_family_rules(self, ipv6: bool, *, keep_cut: bool) -> None:
        ruleset = self._build_restore_ruleset(ipv6, cut_family=keep_cut)
        if self._run_ipt_restore(ipv6, ruleset):
            return

        # Fail-closed fallback when iptables-restore is unavailable:
        # set OUTPUT policy to DROP and flush OUTPUT BEFORE flushing
        # BUI_KILLSWITCH so no prior ACCEPT rules stay reachable mid-reload (#196).
        self._run_ipt(ipv6, ["-P", "OUTPUT", "DROP"])
        self._run_ipt(ipv6, ["-N", KILLSWITCH_CHAIN], check=False)
        self._run_ipt(ipv6, ["-N", DNS_ALLOW_CHAIN], check=False)
        self._run_ipt(ipv6, ["-F", "INPUT"])
        self._run_ipt(ipv6, ["-F", "OUTPUT"])
        self._run_ipt(ipv6, ["-F", KILLSWITCH_CHAIN])
        self._run_ipt(ipv6, ["-F", DNS_ALLOW_CHAIN])
        for rule_args in self._build_family_rules(ipv6, cut_family=keep_cut):
            self._run_ipt(ipv6, rule_args)
        self._run_ipt(ipv6, ["-P", "OUTPUT", "ACCEPT"])

    def _apply_firewall(self, *, prev_state: dict[str, Any] | None = None) -> None:
        """Atomically replace filter-table rules across both families with fail-closed guard (#196).

        Preserves each family's existing cut guard independently (never collapsing
        per-family state into an aggregate flag), engages ``BUI_KILLSWITCH DROP``
        on open/unknown families before committing changes, waits for verified DNS
        proxy reload/ack, and releases the guard only on families that were
        previously confirmed open. On rollback failure or unacknowledged DNS
        rollback, marks policy unresolved and keeps guards engaged until reconciled.
        """
        families = self._active_families()
        if not families:
            if self.dns_rules_file is not None:
                self._write_dns_rules_and_reload()
            return

        orig_cut_map = dict(self._cut_by_family)
        orig_unknown = set(self._unknown_cut_families)
        orig_policy_unresolved = self._policy_unresolved
        orig_unresolved_reason = self._policy_unresolved_reason
        orig_unresolved_guard = self._unresolved_guard_active
        open_families = [
            f for f in families
            if not orig_cut_map.get(f, False) and f not in orig_unknown
        ]
        if not self.dry_run and open_families:
            if not self._engage_killswitch_guard(open_families):
                raise RuntimeError("Failed to engage killswitch guard on all address families")

        try:
            for ipv6 in families:
                fam_keep_cut = (
                    orig_cut_map.get(ipv6, False)
                    or ipv6 in orig_unknown
                    or not self.dry_run
                )
                self._apply_family_rules(ipv6, keep_cut=fam_keep_cut)
                if fam_keep_cut:
                    self._cut_by_family[ipv6] = True
                    self._unknown_cut_families.discard(ipv6)
            if self.dns_rules_file is not None:
                self._write_dns_rules_and_reload()
            if not self.dry_run and open_families:
                if not self._release_killswitch_guard(open_families):
                    if prev_state is None:
                        self._mark_policy_unresolved(
                            "Failed to release killswitch guard on all previously open families"
                        )
                    raise RuntimeError("Failed to release killswitch guard on all address families")
        except Exception as apply_err:
            if prev_state is not None:
                self.ip_mode = prev_state["ip_mode"]
                self.ip_cidrs = list(prev_state["ip_cidrs"])
                self.dns_mode = prev_state["dns_mode"]
                self.dns_hosts = list(prev_state["dns_hosts"])
                self.dns_deny_hosts = list(prev_state["dns_deny_hosts"])
                fw_rollback_ok = True
                for ipv6 in families:
                    try:
                        self._apply_family_rules(ipv6, keep_cut=True)
                        self._cut_by_family[ipv6] = True
                        self._unknown_cut_families.discard(ipv6)
                    except Exception:
                        fw_rollback_ok = False
                        self._cut_by_family[ipv6] = False
                        self._unknown_cut_families.add(ipv6)
                dns_rollback_ok = (
                    self._rollback_dns_rules_verified()
                    if self.dns_rules_file is not None
                    else True
                )
                if fw_rollback_ok and dns_rollback_ok:
                    if open_families and not self.dry_run:
                        if not self._release_killswitch_guard(open_families):
                            self._mark_policy_unresolved(
                                "Rollback succeeded but releasing killswitch guard failed"
                            )
                            raise RuntimeError(
                                f"Firewall update failed ({apply_err}); rollback guard kept active"
                            ) from apply_err
                    for f in families:
                        if f not in open_families:
                            self._cut_by_family[f] = True
                            self._unknown_cut_families.discard(f)
                    # Rollback and guard release succeeded cleanly — do not leave
                    # stale unresolved state from a transient release error (#196).
                    self._policy_unresolved = orig_policy_unresolved
                    self._policy_unresolved_reason = orig_unresolved_reason
                    self._unresolved_guard_active = orig_unresolved_guard
                else:
                    reason = (
                        "firewall rollback failed"
                        if not fw_rollback_ok
                        else "DNS proxy rollback unacknowledged"
                    )
                    self._mark_policy_unresolved(reason)
                    raise RuntimeError(
                        f"Firewall update failed ({apply_err}); {reason}, keeping killswitch guard active"
                    ) from apply_err
            else:
                self._mark_policy_unresolved(f"Firewall update failed: {apply_err}")
            raise

    def _reconcile_policy(self) -> None:
        """Re-apply current firewall + DNS policy and require verified ack before releasing unresolved guard."""
        families = self._active_families()
        try:
            for ipv6 in families:
                self._apply_family_rules(ipv6, keep_cut=True)
                self._cut_by_family[ipv6] = True
                self._unknown_cut_families.discard(ipv6)
            if self.dns_rules_file is not None:
                self._write_dns_rules_and_reload()
        except Exception as e:
            self._mark_policy_unresolved(f"Policy reconciliation failed: {e}")
            raise RuntimeError(f"Policy reconciliation failed: {e}") from e

        self._policy_unresolved = False
        self._policy_unresolved_reason = None
        self._unresolved_guard_active = False
        if not self._user_cut and not self.dry_run and families:
            if not self._release_killswitch_guard(families):
                raise RuntimeError("Policy reconciled, but failed to release killswitch guard on all families")

    def _read_dns_log(self, *, limit: int = 100, since_ts: float = 0.0) -> list[dict[str, Any]]:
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

    def _count_dns_log_lines(self) -> int:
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
            "log_count": self._count_dns_log_lines(),
        }

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        cmd = req.get("cmd")
        try:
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
                self._user_cut = True
                families = self._active_families()
                if not families:
                    self._cut_fallback = True
                    return self.status_dict()
                errors: list[str] = []
                for ipv6 in families:
                    if not self._ensure_family_killswitch_guard(ipv6):
                        errors.append(f"{'ipv6' if ipv6 else 'ipv4'}: failed to install killswitch guard")
                resp = self.status_dict()
                if errors:
                    resp.update({"ok": False, "error": "; ".join(errors)})
                return resp

            if cmd == "network.restore":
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
                self._user_cut = False
                if self.is_any_family_cut():
                    # Only flush BUI_KILLSWITCH — never touch OUTPUT directly so a
                    # whitelist's catch-all `-A OUTPUT -j DROP` can never be removed.
                    # Require every active family flush to succeed before clearing cut (#196).
                    families = self._active_families()
                    if not families:
                        self._cut_fallback = False
                        return self.status_dict()
                    errors = []
                    flushed_families: list[bool] = []
                    for ipv6 in families:
                        try:
                            self._run_ipt(ipv6, ["-F", KILLSWITCH_CHAIN], check=True)
                            self._cut_by_family[ipv6] = False
                            self._unknown_cut_families.discard(ipv6)
                            flushed_families.append(ipv6)
                        except Exception as e:
                            errors.append(f"{'ipv6' if ipv6 else 'ipv4'}: {e}")
                    if errors:
                        # Re-engage guard only on families we just flushed; families whose
                        # flush failed keep their prior guard state (#196).
                        if flushed_families:
                            self._engage_killswitch_guard(flushed_families)
                        resp = self.status_dict()
                        resp.update({
                            "ok": False,
                            "error": f"Failed to restore network: {'; '.join(errors)}",
                        })
                        return resp
                return self.status_dict()

            if cmd in ("firewall.reload", "dns.reload", "dns.allow", "dns.block") and self._policy_unresolved:
                return {
                    "ok": False,
                    "error": (
                        f"Policy is unresolved ({self._policy_unresolved_reason}); "
                        "reconcile via policy.reconcile or network.restore before making edits"
                    ),
                }

            if cmd == "firewall.reload":
                mode = str(req.get("ip_mode", "off"))
                if mode not in ("off", "whitelist", "blacklist"):
                    return {"ok": False, "error": f"Invalid ip_mode: {mode!r}"}
                raw_cidrs = req.get("ip_cidrs", [])
                if not isinstance(raw_cidrs, list):
                    return {"ok": False, "error": "ip_cidrs must be a list"}
                validated = [_validate_cidr(str(c)) for c in raw_cidrs]
                prev_state = {
                    "ip_mode": self.ip_mode,
                    "ip_cidrs": list(self.ip_cidrs),
                    "dns_mode": self.dns_mode,
                    "dns_hosts": list(self.dns_hosts),
                    "dns_deny_hosts": list(self.dns_deny_hosts),
                }
                self.ip_mode = mode
                self.ip_cidrs = validated
                try:
                    self._apply_firewall(prev_state=prev_state)
                except Exception:
                    self.ip_mode = prev_state["ip_mode"]
                    self.ip_cidrs = prev_state["ip_cidrs"]
                    raise
                return self.status_dict()

            if cmd == "dns.reload":
                if self.dns_rules_file is None:
                    return {"ok": False, "error": "DNS proxy is not active for this instance"}
                mode = str(req.get("mode", "off"))
                if mode not in ("off", "whitelist", "blacklist"):
                    return {"ok": False, "error": f"Invalid dns mode: {mode!r}"}
                raw_hosts = req.get("hosts", [])
                if not isinstance(raw_hosts, list):
                    return {"ok": False, "error": "hosts must be a list"}
                raw_deny = req.get("deny_hosts", [])
                if not isinstance(raw_deny, list):
                    return {"ok": False, "error": "deny_hosts must be a list"}
                prev_state = {
                    "ip_mode": self.ip_mode,
                    "ip_cidrs": list(self.ip_cidrs),
                    "dns_mode": self.dns_mode,
                    "dns_hosts": list(self.dns_hosts),
                    "dns_deny_hosts": list(self.dns_deny_hosts),
                }
                self.dns_mode = mode
                self.dns_hosts = [_validate_host(str(h)) for h in raw_hosts]
                self.dns_deny_hosts = [_validate_host(str(h)) for h in raw_deny]
                prev_dns_suppressed = (self.ip_mode == "whitelist" and prev_state["dns_mode"] == "off")
                new_dns_suppressed = (self.ip_mode == "whitelist" and self.dns_mode == "off")
                if (
                    (prev_state["dns_mode"] == "whitelist") != (self.dns_mode == "whitelist")
                    or prev_dns_suppressed != new_dns_suppressed
                ):
                    try:
                        self._apply_firewall(prev_state=prev_state)
                    except Exception:
                        self.dns_mode = prev_state["dns_mode"]
                        self.dns_hosts = prev_state["dns_hosts"]
                        self.dns_deny_hosts = prev_state["dns_deny_hosts"]
                        raise
                else:
                    try:
                        self._write_dns_rules_and_reload()
                    except Exception as apply_err:
                        self.dns_mode = prev_state["dns_mode"]
                        self.dns_hosts = prev_state["dns_hosts"]
                        self.dns_deny_hosts = prev_state["dns_deny_hosts"]
                        if not self._rollback_dns_rules_verified():
                            self._mark_policy_unresolved(
                                "DNS policy rollback unacknowledged after failed dns.reload"
                            )
                            raise RuntimeError(
                                f"{apply_err}; DNS rollback unacknowledged — policy unresolved, killswitch guard engaged"
                            ) from apply_err
                        raise
                return self.status_dict()

            if cmd == "dns.allow":
                if self.dns_rules_file is None:
                    return {"ok": False, "error": "DNS proxy is not active for this instance"}
                host = _validate_host(str(req.get("host", "")))
                prev_mode = self.dns_mode
                prev_hosts = list(self.dns_hosts)
                prev_deny = list(self.dns_deny_hosts)
                self.dns_deny_hosts = [h for h in self.dns_deny_hosts if not _pattern_covered_by(h, host)]
                if self.dns_mode == "whitelist":
                    if host not in self.dns_hosts:
                        self.dns_hosts.append(host)
                elif self.dns_mode == "blacklist":
                    self.dns_hosts = [h for h in self.dns_hosts if not _pattern_covered_by(h, host)]
                try:
                    self._write_dns_rules_and_reload()
                except Exception as apply_err:
                    self.dns_mode = prev_mode
                    self.dns_hosts = prev_hosts
                    self.dns_deny_hosts = prev_deny
                    if not self._rollback_dns_rules_verified():
                        self._mark_policy_unresolved(
                            "DNS policy rollback unacknowledged after failed dns.allow"
                        )
                        raise RuntimeError(
                            f"{apply_err}; DNS rollback unacknowledged — policy unresolved, killswitch guard engaged"
                        ) from apply_err
                    raise
                return self.status_dict()

            if cmd == "dns.block":
                if self.dns_rules_file is None:
                    return {"ok": False, "error": "DNS proxy is not active for this instance"}
                host = _validate_host(str(req.get("host", "")))
                prev_mode = self.dns_mode
                prev_hosts = list(self.dns_hosts)
                prev_deny = list(self.dns_deny_hosts)
                if self.dns_mode == "off":
                    if self.ip_mode == "whitelist":
                        # In IP-whitelist-only mode all recursive DNS is already blocked;
                        # never switch to blacklist mode (which would open other domains).
                        if host not in self.dns_deny_hosts:
                            self.dns_deny_hosts.append(host)
                    else:
                        self.dns_mode = "blacklist"
                        self.dns_hosts = [host]
                elif self.dns_mode == "blacklist":
                    if host not in self.dns_hosts:
                        self.dns_hosts.append(host)
                elif self.dns_mode == "whitelist":
                    # Remove any whitelisted entries completely covered by the blocked host/pattern (#257)
                    self.dns_hosts = [h for h in self.dns_hosts if not _pattern_covered_by(h, host)]
                    # If any remaining broader/overlapping pattern still matches `host` or its subdomains,
                    # add an explicit deny override so blocking takes effect immediately.
                    if any(_patterns_overlap(host, p) for p in self.dns_hosts):
                        if host not in self.dns_deny_hosts:
                            self.dns_deny_hosts.append(host)
                try:
                    self._write_dns_rules_and_reload()
                except Exception as apply_err:
                    self.dns_mode = prev_mode
                    self.dns_hosts = prev_hosts
                    self.dns_deny_hosts = prev_deny
                    if not self._rollback_dns_rules_verified():
                        self._mark_policy_unresolved(
                            "DNS policy rollback unacknowledged after failed dns.block"
                        )
                        raise RuntimeError(
                            f"{apply_err}; DNS rollback unacknowledged — policy unresolved, killswitch guard engaged"
                        ) from apply_err
                    raise
                return self.status_dict()

            if cmd == "dns.log":
                limit = int(req.get("limit", 100))
                since_ts = float(req.get("since_ts", 0.0))
                entries = self._read_dns_log(limit=limit, since_ts=since_ts)
                return {"ok": True, "entries": entries}

            return {"ok": False, "error": f"Unknown command: {cmd!r}"}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def dial_local_port(self, req: dict[str, Any]) -> socket.socket:
        """Open a TCP connection to a local sandbox listener inside this netns.

        Tags the socket with ``SO_MARK 0x54`` (allowed by iptables before any
        loopback/LAN blacklist, unforgeable by sandboxed processes) so live
        host port forwarding works even when loopback egress is blacklisted.
        """
        if self.is_any_family_cut():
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


def serve_control_socket(
    socket_path: Path,
    controller: LiveNetController,
    *,
    watch_pid: int = 0,
    cleanup_dir: Path | None = None,
    max_dial_workers: int = MAX_DIAL_WORKERS,
    max_pending_dials: int = MAX_PENDING_DIALS,
) -> None:
    """Bind ``socket_path`` (mode 0600) and serve JSON-line requests until ``watch_pid`` exits."""
    socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    socket_path.unlink(missing_ok=True)

    old_umask = os.umask(0o177)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(str(socket_path))
        os.chmod(socket_path, 0o600)
        srv.listen(64)
    finally:
        os.umask(old_umask)

    running = True

    def _stop(*_args) -> None:
        nonlocal running
        running = False

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)

    dial_sem = threading.Semaphore(max(1, max_pending_dials))
    dial_pool = ThreadPoolExecutor(max_workers=max(1, max_dial_workers))

    try:
        while running:
            if watch_pid > 0 and not _pid_alive(watch_pid):
                break
            try:
                readable, _, _ = select.select([srv], [], [], 0.25)
            except (InterruptedError, OSError):
                continue
            if not readable:
                continue
            try:
                conn, _ = srv.accept()
            except OSError:
                continue

            close_conn = True
            try:
                conn.settimeout(2.0)
                data = b""
                while b"\n" not in data and len(data) < 65536:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                line = data.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    req = json.loads(line)
                except json.JSONDecodeError as e:
                    resp = {"ok": False, "error": f"Invalid JSON: {e}"}
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                    continue

                if isinstance(req, dict) and req.get("cmd") == "port.dial":
                    # Bounded thread pool prevents TasksMax exhaustion during connection floods
                    if not dial_sem.acquire(blocking=False):
                        err_resp = {"ok": False, "error": "Too many concurrent port dial requests"}
                        try:
                            conn.sendall((json.dumps(err_resp) + "\n").encode("utf-8"))
                        except OSError:
                            pass
                        continue
                    close_conn = False
                    try:
                        dial_pool.submit(_handle_dial_connection, conn, controller, req, dial_sem)
                    except Exception:
                        dial_sem.release()
                        close_conn = True
                    continue

                resp = controller.handle_request(req if isinstance(req, dict) else {})
                try:
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                except OSError:
                    pass
            except OSError:
                pass
            finally:
                if close_conn:
                    try:
                        conn.close()
                    except OSError:
                        pass
    finally:
        dial_pool.shutdown(wait=False, cancel_futures=True)
        srv.close()
        socket_path.unlink(missing_ok=True)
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
    parser.add_argument("--rules-file", default=None)
    parser.add_argument("--dns-pid-file", default=None)
    parser.add_argument("--dns-log", default=None)
    parser.add_argument("--init-state", default=None)
    parser.add_argument("--cleanup-dir", default=None, help="Temp directory to remove on daemon exit")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    init_state: dict[str, Any] = {}
    dns_aliases: list[str] = []
    if args.init_state and Path(args.init_state).exists():
        init_state = json.loads(Path(args.init_state).read_text())
        for entry in init_state.get("dns_aliases", []):
            dns_aliases.append(str(entry))
        if not dns_aliases:
            for pair in init_state.get("dns_servers", []):
                if isinstance(pair, (list, tuple)) and pair:
                    dns_aliases.append(str(pair[0]))

    controller = LiveNetController(
        iptables_path=args.iptables,
        ip6tables_path=args.ip6tables,
        is_multicall=args.multicall,
        dns_rules_file=Path(args.rules_file) if args.rules_file else None,
        dns_pid_file=Path(args.dns_pid_file) if args.dns_pid_file else None,
        dns_log_file=Path(args.dns_log) if args.dns_log else None,
        dns_aliases=dns_aliases,
        initial_state=init_state,
        dry_run=args.dry_run,
    )
    serve_control_socket(
        Path(args.socket),
        controller,
        watch_pid=args.watch_pid,
        cleanup_dir=Path(args.cleanup_dir) if args.cleanup_dir else None,
    )


if __name__ == "__main__":
    main()
