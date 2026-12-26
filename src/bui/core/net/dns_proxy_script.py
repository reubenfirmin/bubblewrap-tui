#!/usr/bin/env python3
"""Minimal DNS proxy for hostname filtering inside pasta network namespace.

This proxy intercepts DNS queries on 127.0.0.1:53 and:
- Rejects malformed/multi-question/cyclic DNS queries fail-closed (FORMERR)
- Returns NXDOMAIN for blocked hostnames (including explicit deny overrides)
- Forwards allowed queries to the upstream DNS server tagged with SO_MARK 0x53
- In hostname whitelist mode, parses A/AAAA answers and dynamically inserts
  approved non-blacklisted IPs into the ``BUI_DNS_ALLOW`` firewall chain BEFORE
  returning the reply to the sandbox (blocking direct-IP and DoH bypasses).

No external dependencies - uses only Python stdlib.

This script is loaded from package resources by dns_proxy.py and written to
the sandbox temp directory at runtime.
The placeholders are replaced via ``str.format()`` at generation time.
"""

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

# Configuration injected at generation time
UPSTREAM_DNS = "{upstream_dns}"
UPSTREAM_PORT = {upstream_port}
MODE = "{mode}"  # "off", "whitelist", or "blacklist"
HOSTS = {hosts}
DENY_HOSTS = {deny_hosts}
RULES_FILE = {rules_file}
LOG_FILE = {log_file}
IPTABLES_PATH = {iptables_path}
IP6TABLES_PATH = {ip6tables_path}
IS_MULTICALL = {is_multicall}
BLOCKED_CIDRS = {blocked_cidrs}

DNS_ALLOW_CHAIN = "BUI_DNS_ALLOW"
MAX_COMPRESSION_DEPTH = 10  # Limit recursion to prevent DoS from pointer loops
MAX_LOG_BYTES = 1024 * 1024  # 1 MiB cap to prevent host /tmp disk exhaustion
MAX_INFLIGHT_QUERIES = 64  # Bound concurrent packets to prevent UDP flood OOM
MAX_DYNAMIC_ALLOW_IPS = 1024  # Cap dynamic BUI_DNS_ALLOW entries per family
SO_MARK = 36  # Linux SOL_SOCKET SO_MARK (requires CAP_NET_ADMIN in netns)
DNS_PROXY_MARK = 0x53  # Kernel-enforced mark distinguishing proxy from sandboxed apps

_STATE_LOCK = threading.Lock()
_LOG_LOCK = threading.Lock()
_ALLOW_LOCK = threading.Lock()
_RELOAD_EVENT = threading.Event()
_INFLIGHT_SEM = threading.Semaphore(MAX_INFLIGHT_QUERIES)
_ALLOWED_V4: "OrderedDict[str, None]" = OrderedDict()
_ALLOWED_V6: "OrderedDict[str, None]" = OrderedDict()


def _compile_blocked_networks(cidrs: list[str]) -> tuple[list, list]:
    v4_nets = []
    v6_nets = []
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


_BLOCKED_NETS_V4, _BLOCKED_NETS_V6 = _compile_blocked_networks(BLOCKED_CIDRS)


def _ipt_base_cmd(ipv6: bool) -> list[str] | None:
    if ipv6:
        if not IP6TABLES_PATH:
            return None
        return [IP6TABLES_PATH, "ip6tables"] if IS_MULTICALL else [IP6TABLES_PATH]
    if not IPTABLES_PATH:
        return None
    return [IPTABLES_PATH, "iptables"] if IS_MULTICALL else [IPTABLES_PATH]


def _run_ipt(ipv6: bool, args: list[str]) -> None:
    base = _ipt_base_cmd(ipv6)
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


def flush_dynamic_allowlist() -> None:
    """Clear BUI_DNS_ALLOW rules and in-memory cache (called on rule reload)."""
    with _ALLOW_LOCK:
        _ALLOWED_V4.clear()
        _ALLOWED_V6.clear()
        _run_ipt(False, ["-F", DNS_ALLOW_CHAIN])
        _run_ipt(True, ["-F", DNS_ALLOW_CHAIN])


def _is_ip_blacklisted(ip_obj) -> bool:
    with _STATE_LOCK:
        nets = _BLOCKED_NETS_V6 if ip_obj.version == 6 else _BLOCKED_NETS_V4
    return any(ip_obj in net for net in nets)


def allow_resolved_ips(ipv4s: list[str], ipv6s: list[str]) -> None:
    """Insert approved, non-blacklisted resolved IPs into BUI_DNS_ALLOW."""
    with _STATE_LOCK:
        if MODE != "whitelist":
            return

    for is_v6, ips in ((False, ipv4s), (True, ipv6s)):
        if _ipt_base_cmd(is_v6) is None:
            continue
        cache = _ALLOWED_V6 if is_v6 else _ALLOWED_V4
        suffix = "/128" if is_v6 else "/32"
        for raw_ip in ips:
            try:
                ip_obj = ipaddress.ip_address(raw_ip)
            except ValueError:
                continue
            if (ip_obj.version == 6) != is_v6:
                continue
            if _is_ip_blacklisted(ip_obj):
                continue
            norm = str(ip_obj)
            with _ALLOW_LOCK:
                if norm in cache:
                    cache.move_to_end(norm)
                    continue
                _run_ipt(is_v6, ["-A", DNS_ALLOW_CHAIN, "-d", f"{{norm}}{{suffix}}", "-j", "ACCEPT"])
                cache[norm] = None
                while len(cache) > MAX_DYNAMIC_ALLOW_IPS:
                    old_ip, _ = cache.popitem(last=False)
                    _run_ipt(is_v6, ["-D", DNS_ALLOW_CHAIN, "-d", f"{{old_ip}}{{suffix}}", "-j", "ACCEPT"])


def parse_qname(
    data: bytes,
    offset: int,
    depth: int = 0,
    visited: set | None = None,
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
        # Reject non-printable / control / whitespace bytes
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
        # Skip RR owner name (may be root or compressed pointer)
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


def forward(query: bytes) -> bytes:
    """Forward DNS query to upstream server without leaking sockets."""
    family = socket.AF_INET6 if ":" in UPSTREAM_DNS else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            try:
                # Tag upstream DNS packets with SO_MARK so iptables blocks direct
                # queries from unprivileged sandboxed processes.
                sock.setsockopt(socket.SOL_SOCKET, SO_MARK, DNS_PROXY_MARK)
            except OSError:
                pass
            sock.settimeout(5.0)
            sock.sendto(query, (UPSTREAM_DNS, UPSTREAM_PORT))
            response, _ = sock.recvfrom(4096)
            return response
    except Exception:
        return b""


def _matches_pattern(hostname: str, pattern: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    if not pattern:
        return False
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return hostname.endswith(suffix) and hostname != suffix[1:]
    return hostname == pattern or hostname.endswith("." + pattern)


def should_block(hostname: str) -> bool:
    """Check if hostname should be blocked.

    Security invariants:
    - Empty/malformed hostnames ALWAYS fail closed (blocked).
    - Explicit ``DENY_HOSTS`` are evaluated BEFORE allowlist rules so blocking a
      subdomain overrides a whitelisted parent domain.
    """
    hostname = hostname.lower().rstrip(".")
    if not hostname:
        return True

    with _STATE_LOCK:
        mode = MODE
        hosts = list(HOSTS)
        deny_hosts = list(DENY_HOSTS)

    for pattern in deny_hosts:
        if _matches_pattern(hostname, pattern):
            return True

    if mode == "off":
        return False

    for pattern in hosts:
        if _matches_pattern(hostname, pattern):
            return mode == "blacklist"

    return mode == "whitelist"


def reload_rules(*_args) -> None:
    """Reload MODE, HOSTS, DENY_HOSTS, and BLOCKED_CIDRS atomically from RULES_FILE."""
    global MODE, HOSTS, DENY_HOSTS, BLOCKED_CIDRS, _BLOCKED_NETS_V4, _BLOCKED_NETS_V6
    if not RULES_FILE:
        return
    try:
        with open(RULES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        new_mode = data.get("mode")
        new_hosts = data.get("hosts")
        new_deny = data.get("deny_hosts")
        new_blocked_cidrs = data.get("blocked_cidrs")
        if new_mode in ("off", "whitelist", "blacklist") and isinstance(new_hosts, list):
            with _STATE_LOCK:
                MODE = new_mode
                HOSTS = [str(h) for h in new_hosts]
                if isinstance(new_deny, list):
                    DENY_HOSTS = [str(h) for h in new_deny]
                if isinstance(new_blocked_cidrs, list):
                    BLOCKED_CIDRS = [str(c) for c in new_blocked_cidrs]
                    _BLOCKED_NETS_V4, _BLOCKED_NETS_V6 = _compile_blocked_networks(BLOCKED_CIDRS)
            # Flush cached dynamic firewall rules so revoked domains cannot stay reachable
            flush_dynamic_allowlist()
    except Exception:
        pass


def log_query(hostname: str, blocked: bool) -> None:
    """Append a structured DNS query event to LOG_FILE with bounded disk usage."""
    if not LOG_FILE:
        return
    try:
        with _STATE_LOCK:
            current_mode = MODE
        entry = json.dumps({{
            "ts": round(time.time(), 3),
            "hostname": hostname,
            "action": "block" if blocked else "allow",
            "mode": current_mode,
        }}) + "\n"
        with _LOG_LOCK:
            try:
                if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) >= MAX_LOG_BYTES:
                    with open(LOG_FILE, "rb") as rf:
                        rf.seek(max(0, os.path.getsize(LOG_FILE) - (MAX_LOG_BYTES // 2)))
                        tail = rf.read()
                    nl = tail.find(b"\n")
                    kept = tail[nl + 1 :] if nl != -1 else b""
                    with open(LOG_FILE, "wb") as wf:
                        wf.write(kept)
            except OSError:
                pass
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(entry)
    except Exception:
        pass


def handle_packet(sock: socket.socket, data: bytes, addr: tuple) -> None:
    """Process one DNS UDP datagram concurrently without stalling other queries."""
    try:
        if len(data) < 12:
            return
        qname, valid = parse_query(data)
        if not valid:
            log_query("<malformed>", True)
            response = make_error_response(data, rcode=1)
            if response:
                sock.sendto(response, addr)
            return

        blocked = should_block(qname)
        log_query(qname, blocked)

        if blocked:
            response = make_nxdomain(data)
        else:
            response = forward(data)
            if response:
                # Populate BUI_DNS_ALLOW BEFORE replying to the sandbox so the
                # client's immediate SYN packet matches the allowlist cleanly.
                ipv4s, ipv6s = extract_response_ips(response)
                if ipv4s or ipv6s:
                    allow_resolved_ips(ipv4s, ipv6s)

        if response:
            sock.sendto(response, addr)
    except Exception:
        pass
    finally:
        _INFLIGHT_SEM.release()


def _handle_sighup(*_args) -> None:
    """Async-signal-safe SIGHUP handler that wakes the reload worker thread."""
    _RELOAD_EVENT.set()


def _reload_worker() -> None:
    """Apply queued rule reloads off the signal handler to prevent lock deadlocks."""
    while True:
        _RELOAD_EVENT.wait()
        _RELOAD_EVENT.clear()
        reload_rules()


def main():
    """Main proxy loop."""
    if RULES_FILE:
        reload_rules()
        threading.Thread(target=_reload_worker, daemon=True).start()
        try:
            signal.signal(signal.SIGHUP, _handle_sighup)
        except Exception:
            pass

    # Bind to localhost:53
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        sock.bind(("127.0.0.1", 53))
    except PermissionError:
        print("DNS proxy: Permission denied binding to port 53", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"DNS proxy: Failed to bind: {{e}}", file=sys.stderr)
        sys.exit(1)

    # Signal ready by writing to fd 3 if available (for init script coordination)
    try:
        os.write(3, b"ready\n")
        os.close(3)
    except OSError:
        pass  # fd 3 not available, continue anyway

    with ThreadPoolExecutor(max_workers=8) as pool:
        while True:
            try:
                data, addr = sock.recvfrom(4096)
                if not _INFLIGHT_SEM.acquire(blocking=False):
                    # Shed excess UDP flood load instead of queuing unboundedly
                    continue
                try:
                    pool.submit(handle_packet, sock, data, addr)
                except Exception:
                    _INFLIGHT_SEM.release()
            except Exception:
                continue


if __name__ == "__main__":
    main()
