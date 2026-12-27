#!/usr/bin/env python3
"""Standalone stdlib DNS proxy for hostname filtering inside pasta network namespaces.

Intercepts DNS queries on ``127.0.0.1:53`` and:
- Rejects malformed/multi-question/cyclic DNS queries fail-closed (FORMERR)
- Returns NXDOMAIN for blocked hostnames (including explicit deny overrides)
- Forwards allowed queries to the upstream DNS server tagged with ``SO_MARK 0x53``
- In hostname whitelist mode, parses A/AAAA answers and dynamically inserts
  approved non-blacklisted IPs into the ``BUI_DNS_ALLOW`` firewall chain BEFORE
  returning the reply to the sandbox (blocking direct-IP and DoH bypasses).

Uses only Python stdlib so it runs directly inside pasta's namespace via:
    python3 .../dns_proxy_script.py --config /tmp/bui-net-.../dns_config.json
"""

from __future__ import annotations

import argparse
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any

DNS_ALLOW_CHAIN = "BUI_DNS_ALLOW"
MAX_COMPRESSION_DEPTH = 10  # Limit recursion to prevent DoS from pointer loops
MAX_LOG_BYTES = 1024 * 1024  # 1 MiB cap to prevent host /tmp disk exhaustion
MAX_INFLIGHT_QUERIES = 64  # Bound concurrent packets to prevent UDP flood OOM
MAX_DYNAMIC_ALLOW_IPS = 1024  # Cap dynamic BUI_DNS_ALLOW entries per family
SO_MARK = 36  # Linux SOL_SOCKET SO_MARK (requires CAP_NET_ADMIN in netns)
DNS_PROXY_MARK = 0x53  # Kernel-enforced mark distinguishing proxy from sandboxed apps


def _compile_blocked_networks(cidrs: list[str]) -> tuple[list[Any], list[Any]]:
    v4_nets: list[Any] = []
    v6_nets: list[Any] = []
    for raw in cidrs:
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            continue
        if net.version == 6:
            v6_nets.append(net)
        else:
            v4_nets.append(net)
    return v4_nets, v6_nets


def parse_qname(
    data: bytes,
    offset: int,
    depth: int = 0,
    visited: set[int] | None = None,
) -> tuple[str, int, bool]:
    """Strictly parse a DNS name from ``data`` starting at ``offset``.

    Returns ``(hostname, next_offset, is_valid)``. Rejects compression cycles,
    excessive depth, reserved label bits (0x40/0x80), truncated labels/pointers,
    control characters, and names exceeding 253 bytes.
    """
    if visited is None:
        visited = set()

    if depth > MAX_COMPRESSION_DEPTH or offset < 0 or offset >= len(data):
        return "", offset, False

    if offset in visited:
        return "", offset, False
    visited.add(offset)

    labels: list[str] = []
    total_len = 0
    while True:
        if offset >= len(data):
            return "", offset, False
        length = data[offset]
        if length == 0:
            offset += 1
            break
        top_bits = length & 0xC0
        if top_bits == 0xC0:
            if offset + 2 > len(data):
                return "", offset, False
            pointer = struct.unpack("!H", data[offset : offset + 2])[0] & 0x3FFF
            if pointer >= len(data):
                return "", offset, False
            suffix, _, ok = parse_qname(data, pointer, depth + 1, visited)
            if not ok:
                return "", offset, False
            if suffix:
                labels.append(suffix)
            offset += 2
            break
        if top_bits != 0:
            # RFC 1035 reserved label bits (0x40 / 0x80) are invalid
            return "", offset, False
        offset += 1
        if offset + length > len(data):
            return "", offset, False
        raw_label = data[offset : offset + length]
        if any(b <= 0x20 or b >= 0x7F for b in raw_label):
            return "", offset, False
        label = raw_label.decode("ascii")
        total_len += len(label) + 1
        if total_len > 254:
            return "", offset, False
        labels.append(label)
        offset += length

    hostname = ".".join(labels)
    if not hostname or len(hostname) > 253:
        return "", offset, False
    return hostname, offset, True


def parse_query(data: bytes) -> tuple[str, bool]:
    """Validate and extract the single question hostname from a DNS query packet."""
    if len(data) < 12:
        return "", False
    flags, qdcount = struct.unpack("!HH", data[2:6])
    # Must be a query (QR=0) with exactly 1 question
    if (flags & 0x8000) != 0 or qdcount != 1:
        return "", False
    qname, next_off, ok = parse_qname(data, 12)
    if not ok or next_off + 4 > len(data):
        return "", False
    return qname, True


def extract_response_ips(response: bytes) -> tuple[list[str], list[str]]:
    """Extract A (IPv4) and AAAA (IPv6) record addresses from a DNS response."""
    ipv4s: list[str] = []
    ipv6s: list[str] = []
    if len(response) < 12:
        return ipv4s, ipv6s

    flags, qdcount, ancount = struct.unpack("!HHH", response[2:8])
    if (flags & 0x8000) == 0 or (flags & 0x000F) != 0:
        return ipv4s, ipv6s

    offset = 12
    for _ in range(min(qdcount, 16)):
        _, offset, ok = parse_qname(response, offset)
        if not ok or offset + 4 > len(response):
            return ipv4s, ipv6s
        offset += 4

    for _ in range(min(ancount, 64)):
        if offset >= len(response):
            break
        if response[offset] == 0:
            offset += 1
        else:
            _, offset, ok = parse_qname(response, offset)
            if not ok:
                break
        if offset + 10 > len(response):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", response[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(response):
            break
        rdata = response[offset : offset + rdlength]
        offset += rdlength
        if rclass == 1 and rtype == 1 and rdlength == 4:
            ip = socket.inet_ntop(socket.AF_INET, rdata)
            if ip not in ipv4s:
                ipv4s.append(ip)
        elif rclass == 1 and rtype == 28 and rdlength == 16:
            ip = socket.inet_ntop(socket.AF_INET6, rdata)
            if ip not in ipv6s:
                ipv6s.append(ip)

    return ipv4s, ipv6s


def make_error_response(query: bytes, rcode: int = 3) -> bytes:
    """Build a DNS error response (e.g. RCODE=3 NXDOMAIN, RCODE=1 FORMERR)."""
    if len(query) < 12:
        return b""

    txn_id = query[0:2]
    # QR=1, RD=1, RA=1, RCODE=rcode
    flags = struct.pack("!H", 0x8180 | (rcode & 0x0F))

    if rcode == 1:
        # FORMERR: do not echo potentially malformed question bytes
        return txn_id + flags + struct.pack("!HHHH", 0, 0, 0, 0)

    counts = struct.pack("!HHHH", 1, 0, 0, 0)
    _, qend, ok = parse_qname(query, 12)
    if not ok or qend + 4 > len(query):
        return txn_id + struct.pack("!H", 0x8181) + struct.pack("!HHHH", 0, 0, 0, 0)
    question = query[12 : qend + 4]
    return txn_id + flags + counts + question


def make_nxdomain(query: bytes) -> bytes:
    """Build NXDOMAIN response for a DNS query."""
    return make_error_response(query, rcode=3)


def matches_pattern(hostname: str, pattern: str) -> bool:
    """Return True if normalized ``hostname`` matches exact/subdomain or wildcard ``pattern``."""
    pattern = pattern.lower().rstrip(".")
    if not pattern:
        return False
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return hostname.endswith(suffix) and hostname != suffix[1:]
    return hostname == pattern or hostname.endswith("." + pattern)


class DnsProxy:
    """Stateful filtering DNS proxy with live SIGHUP reload, logging, and BUI_DNS_ALLOW updates."""

    def __init__(
        self,
        *,
        upstream_dns: str,
        upstream_port: int = 53,
        mode: str = "off",
        hosts: list[str] | None = None,
        deny_hosts: list[str] | None = None,
        rules_file: str = "",
        log_file: str = "",
        iptables_path: str = "",
        ip6tables_path: str = "",
        is_multicall: bool = False,
        blocked_cidrs: list[str] | None = None,
        max_log_bytes: int = MAX_LOG_BYTES,
    ) -> None:
        self.upstream_dns = str(upstream_dns)
        self.upstream_port = int(upstream_port)
        self.mode = str(mode)
        self.hosts: list[str] = [str(h) for h in (hosts or [])]
        self.deny_hosts: list[str] = [str(h) for h in (deny_hosts or [])]
        self.rules_file = str(rules_file or "")
        self.log_file = str(log_file or "")
        self.iptables_path = str(iptables_path or "")
        self.ip6tables_path = str(ip6tables_path or "")
        self.is_multicall = bool(is_multicall)
        self.blocked_cidrs: list[str] = [str(c) for c in (blocked_cidrs or [])]
        self.max_log_bytes = int(max_log_bytes)

        self._state_lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._allow_lock = threading.Lock()
        self._reload_event = threading.Event()
        self._inflight_sem = threading.Semaphore(MAX_INFLIGHT_QUERIES)
        self._allowed_v4: OrderedDict[str, None] = OrderedDict()
        self._allowed_v6: OrderedDict[str, None] = OrderedDict()
        self._blocked_nets_v4, self._blocked_nets_v6 = _compile_blocked_networks(self.blocked_cidrs)

    @classmethod
    def from_config_dict(cls, cfg: dict[str, Any]) -> "DnsProxy":
        return cls(
            upstream_dns=str(cfg["upstream_dns"]),
            upstream_port=int(cfg.get("upstream_port", 53)),
            mode=str(cfg.get("mode", "off")),
            hosts=list(cfg.get("hosts") or []),
            deny_hosts=list(cfg.get("deny_hosts") or []),
            rules_file=str(cfg.get("rules_file") or ""),
            log_file=str(cfg.get("log_file") or ""),
            iptables_path=str(cfg.get("iptables_path") or ""),
            ip6tables_path=str(cfg.get("ip6tables_path") or ""),
            is_multicall=bool(cfg.get("is_multicall", False)),
            blocked_cidrs=list(cfg.get("blocked_cidrs") or []),
        )

    def _ipt_base_cmd(self, ipv6: bool) -> list[str] | None:
        if ipv6:
            if not self.ip6tables_path:
                return None
            return [self.ip6tables_path, "ip6tables"] if self.is_multicall else [self.ip6tables_path]
        if not self.iptables_path:
            return None
        return [self.iptables_path, "iptables"] if self.is_multicall else [self.iptables_path]

    def _run_ipt(self, ipv6: bool, args: list[str]) -> None:
        base = self._ipt_base_cmd(ipv6)
        if base is None:
            return
        try:
            subprocess.run(
                [*base, *args],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            pass

    def flush_dynamic_allowlist(self) -> None:
        """Clear BUI_DNS_ALLOW rules and in-memory cache (called on rule reload)."""
        with self._allow_lock:
            self._allowed_v4.clear()
            self._allowed_v6.clear()
            self._run_ipt(False, ["-F", DNS_ALLOW_CHAIN])
            self._run_ipt(True, ["-F", DNS_ALLOW_CHAIN])

    def _is_ip_blacklisted(self, ip_obj: Any) -> bool:
        with self._state_lock:
            nets = self._blocked_nets_v6 if ip_obj.version == 6 else self._blocked_nets_v4
        return any(ip_obj in net for net in nets)

    def allow_resolved_ips(self, ipv4s: list[str], ipv6s: list[str]) -> None:
        """Insert approved, non-blacklisted resolved IPs into BUI_DNS_ALLOW."""
        with self._state_lock:
            if self.mode != "whitelist":
                return

        for is_v6, ips in ((False, ipv4s), (True, ipv6s)):
            if self._ipt_base_cmd(is_v6) is None:
                continue
            cache = self._allowed_v6 if is_v6 else self._allowed_v4
            suffix = "/128" if is_v6 else "/32"
            for raw_ip in ips:
                try:
                    ip_obj = ipaddress.ip_address(raw_ip)
                except ValueError:
                    continue
                if (ip_obj.version == 6) != is_v6:
                    continue
                if self._is_ip_blacklisted(ip_obj):
                    continue
                norm = str(ip_obj)
                with self._allow_lock:
                    if norm in cache:
                        cache.move_to_end(norm)
                        continue
                    self._run_ipt(is_v6, ["-A", DNS_ALLOW_CHAIN, "-d", f"{norm}{suffix}", "-j", "ACCEPT"])
                    cache[norm] = None
                    while len(cache) > MAX_DYNAMIC_ALLOW_IPS:
                        old_ip, _ = cache.popitem(last=False)
                        self._run_ipt(
                            is_v6,
                            ["-D", DNS_ALLOW_CHAIN, "-d", f"{old_ip}{suffix}", "-j", "ACCEPT"],
                        )

    def forward(self, query: bytes) -> bytes:
        """Forward DNS query to upstream server without leaking sockets."""
        family = socket.AF_INET6 if ":" in self.upstream_dns else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, SO_MARK, DNS_PROXY_MARK)
                except OSError:
                    pass
                sock.settimeout(5.0)
                sock.sendto(query, (self.upstream_dns, self.upstream_port))
                response, _ = sock.recvfrom(4096)
                return response
        except (OSError, TimeoutError):
            return b""

    def should_block(self, hostname: str) -> bool:
        """Check if hostname should be blocked.

        Security invariants:
        - Empty/malformed hostnames ALWAYS fail closed (blocked).
        - Explicit ``deny_hosts`` are evaluated BEFORE allowlist rules so blocking a
          subdomain overrides a whitelisted parent domain.
        """
        hostname = hostname.lower().rstrip(".")
        if not hostname:
            return True

        with self._state_lock:
            mode = self.mode
            hosts = list(self.hosts)
            deny_hosts = list(self.deny_hosts)

        for pattern in deny_hosts:
            if matches_pattern(hostname, pattern):
                return True

        if mode == "off":
            return False

        for pattern in hosts:
            if matches_pattern(hostname, pattern):
                return mode == "blacklist"

        return mode == "whitelist"

    def reload_rules(self, *_args: Any) -> None:
        """Reload mode, hosts, deny_hosts, and blocked_cidrs atomically from ``rules_file``."""
        if not self.rules_file:
            return
        try:
            with open(self.rules_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            new_mode = data.get("mode")
            new_hosts = data.get("hosts")
            new_deny = data.get("deny_hosts")
            new_blocked_cidrs = data.get("blocked_cidrs")
            if new_mode in ("off", "whitelist", "blacklist") and isinstance(new_hosts, list):
                with self._state_lock:
                    self.mode = new_mode
                    self.hosts = [str(h) for h in new_hosts]
                    if isinstance(new_deny, list):
                        self.deny_hosts = [str(h) for h in new_deny]
                    if isinstance(new_blocked_cidrs, list):
                        self.blocked_cidrs = [str(c) for c in new_blocked_cidrs]
                        self._blocked_nets_v4, self._blocked_nets_v6 = _compile_blocked_networks(
                            self.blocked_cidrs
                        )
                self.flush_dynamic_allowlist()
        except (OSError, json.JSONDecodeError, ValueError):
            pass

    def log_query(self, hostname: str, blocked: bool) -> None:
        """Append a structured DNS query event to ``log_file`` with bounded disk usage."""
        if not self.log_file:
            return
        try:
            with self._state_lock:
                current_mode = self.mode
            entry = json.dumps({
                "ts": round(time.time(), 3),
                "hostname": hostname,
                "action": "block" if blocked else "allow",
                "mode": current_mode,
            }) + "\n"
            with self._log_lock:
                try:
                    if os.path.exists(self.log_file) and os.path.getsize(self.log_file) >= self.max_log_bytes:
                        with open(self.log_file, "rb") as rf:
                            rf.seek(max(0, os.path.getsize(self.log_file) - (self.max_log_bytes // 2)))
                            tail = rf.read()
                        nl = tail.find(b"\n")
                        kept = tail[nl + 1 :] if nl != -1 else b""
                        with open(self.log_file, "wb") as wf:
                            wf.write(kept)
                except OSError:
                    pass
                with open(self.log_file, "a", encoding="utf-8") as f:
                    f.write(entry)
        except OSError:
            pass

    def handle_packet(self, sock: socket.socket, data: bytes, addr: tuple[Any, ...]) -> None:
        """Process one DNS UDP datagram concurrently without stalling other queries."""
        try:
            if len(data) < 12:
                return
            qname, valid = parse_query(data)
            if not valid:
                self.log_query("<malformed>", True)
                response = make_error_response(data, rcode=1)
                if response:
                    sock.sendto(response, addr)
                return

            blocked = self.should_block(qname)
            self.log_query(qname, blocked)

            if blocked:
                response = make_nxdomain(data)
            else:
                response = self.forward(data)
                if response:
                    ipv4s, ipv6s = extract_response_ips(response)
                    if ipv4s or ipv6s:
                        self.allow_resolved_ips(ipv4s, ipv6s)

            if response:
                sock.sendto(response, addr)
        except (OSError, ValueError, struct.error):
            pass
        finally:
            self._inflight_sem.release()

    def _handle_sighup(self, *_args: Any) -> None:
        """Async-signal-safe SIGHUP handler that wakes the reload worker thread."""
        self._reload_event.set()

    def _reload_worker(self) -> None:
        """Apply queued rule reloads off the signal handler to prevent lock deadlocks."""
        while True:
            self._reload_event.wait()
            self._reload_event.clear()
            self.reload_rules()

    def serve_forever(self) -> None:
        """Bind ``127.0.0.1:53`` and serve DNS requests indefinitely."""
        if self.rules_file:
            self.reload_rules()
            threading.Thread(target=self._reload_worker, daemon=True).start()
            try:
                signal.signal(signal.SIGHUP, self._handle_sighup)
            except (OSError, ValueError, AttributeError):
                pass

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            sock.bind(("127.0.0.1", 53))
        except PermissionError:
            print("DNS proxy: Permission denied binding to port 53", file=sys.stderr)
            sys.exit(1)
        except OSError as e:
            print(f"DNS proxy: Failed to bind: {e}", file=sys.stderr)
            sys.exit(1)

        try:
            os.write(3, b"ready\n")
            os.close(3)
        except OSError:
            pass

        with ThreadPoolExecutor(max_workers=8) as pool:
            while True:
                try:
                    data, addr = sock.recvfrom(4096)
                    if not self._inflight_sem.acquire(blocking=False):
                        continue
                    try:
                        pool.submit(self.handle_packet, sock, data, addr)
                    except RuntimeError:
                        self._inflight_sem.release()
                except OSError:
                    continue


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="bui filtering DNS proxy")
    parser.add_argument("--config", required=True, help="Path to JSON DNS proxy configuration file")
    args = parser.parse_args(argv)

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    proxy = DnsProxy.from_config_dict(cfg)
    proxy.serve_forever()


if __name__ == "__main__":
    main()
