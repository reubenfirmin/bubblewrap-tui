#!/usr/bin/env python3
"""Minimal DNS proxy for hostname filtering inside bubblewrap sandbox.

This proxy intercepts DNS queries on 127.0.0.1:53 and either:
- Returns NXDOMAIN for blocked hostnames
- Forwards allowed queries to the upstream DNS server

No external dependencies - uses only Python stdlib.

This script is loaded from package resources by dns_proxy.py and written to
the sandbox temp directory at runtime.
The placeholders (upstream_dns, upstream_port, mode, hosts) are replaced at runtime.
"""

from concurrent.futures import ThreadPoolExecutor
import json
import signal
import socket
import struct
import sys
import os
import threading
import time

# Configuration injected at generation time
UPSTREAM_DNS = "{upstream_dns}"
UPSTREAM_PORT = {upstream_port}
MODE = "{mode}"  # "off", "whitelist", or "blacklist"
HOSTS = {hosts}
RULES_FILE = {rules_file}
LOG_FILE = {log_file}


MAX_COMPRESSION_DEPTH = 10  # Limit recursion to prevent DoS from pointer loops
MAX_LOG_BYTES = 1024 * 1024  # 1 MiB cap to prevent host /tmp disk exhaustion
SO_MARK = 36  # Linux SOL_SOCKET SO_MARK (requires CAP_NET_ADMIN in netns)
DNS_PROXY_MARK = 0x53  # Kernel-enforced mark distinguishing proxy from sandboxed apps
_STATE_LOCK = threading.Lock()
_LOG_LOCK = threading.Lock()


def parse_qname(data: bytes, offset: int, depth: int = 0, visited: set | None = None) -> tuple[str, int]:
    """Extract hostname from DNS query packet.

    DNS names are encoded as length-prefixed labels:
    \\x06github\\x03com\\x00 -> github.com

    Args:
        data: Raw DNS packet bytes
        offset: Starting offset in packet (usually 12 for queries)
        depth: Current recursion depth for compression pointer tracking
        visited: Offsets already followed, used to detect compression cycles

    Returns:
        Tuple of (hostname, new_offset)
    """
    if visited is None:
        visited = set()

    if depth > MAX_COMPRESSION_DEPTH:
        # Reject packets with excessive compression pointer depth
        return "", offset

    # Cycle detection: a pointer that loops back to an offset we already
    # followed (e.g. A -> B -> A) would otherwise be re-followed until the
    # depth limit. Stop as soon as we revisit an offset.
    if offset in visited:
        return "", offset
    visited.add(offset)

    labels = []
    while True:
        if offset >= len(data):
            break
        length = data[offset]
        if length == 0:
            offset += 1
            break
        # Check for compression pointer (0xC0)
        if length & 0xC0 == 0xC0:
            # Compression not expected in queries, but handle gracefully
            if offset + 2 > len(data):
                break  # Malformed packet
            pointer = struct.unpack("!H", data[offset:offset+2])[0] & 0x3FFF
            label, _ = parse_qname(data, pointer, depth + 1, visited)
            labels.append(label)
            offset += 2
            break
        offset += 1
        labels.append(data[offset:offset+length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), offset


def make_nxdomain(query: bytes) -> bytes:
    """Build NXDOMAIN response for a DNS query.

    Sets rcode=3 (NXDOMAIN) and QR=1 (response), RA=1 (recursion available).

    Args:
        query: Original DNS query packet

    Returns:
        DNS response packet with NXDOMAIN status
    """
    if len(query) < 12:
        return b""

    # Copy transaction ID and question
    txn_id = query[0:2]

    # Flags: QR=1 (response), OPCODE=0, AA=0, TC=0, RD=1, RA=1, Z=0, RCODE=3 (NXDOMAIN)
    # Binary: 1000 0001 1000 0011 = 0x8183
    flags = struct.pack("!H", 0x8183)

    # QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    counts = struct.pack("!HHHH", 1, 0, 0, 0)

    # Copy question section from query
    question_start = 12
    question_end = question_start
    while question_end < len(query) and query[question_end] != 0:
        question_end += query[question_end] + 1
    question_end += 5  # null byte + QTYPE (2) + QCLASS (2)

    question = query[question_start:question_end]

    return txn_id + flags + counts + question


def forward(query: bytes) -> bytes:
    """Forward DNS query to upstream server.

    Args:
        query: DNS query packet

    Returns:
        DNS response from upstream, or empty bytes on error
    """
    try:
        family = socket.AF_INET6 if ":" in UPSTREAM_DNS else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            # Tag upstream DNS packets with SO_MARK so iptables can block direct
            # queries to the pasta DNS alias from unprivileged sandboxed processes.
            sock.setsockopt(socket.SOL_SOCKET, SO_MARK, DNS_PROXY_MARK)
        except OSError:
            pass
        sock.settimeout(5.0)
        sock.sendto(query, (UPSTREAM_DNS, UPSTREAM_PORT))
        response, _ = sock.recvfrom(4096)
        sock.close()
        return response
    except Exception:
        return b""


def should_block(hostname: str) -> bool:
    """Check if hostname should be blocked.

    Supports:
    - Exact match: "example.com" matches "example.com"
    - Subdomain match: "example.com" matches "api.example.com"
    - Wildcard match: "*.example.com" matches "api.example.com" but NOT "example.com"

    Args:
        hostname: Hostname to check (lowercase)

    Returns:
        True if hostname should be blocked
    """
    hostname = hostname.lower().rstrip(".")

    with _STATE_LOCK:
        mode = MODE
        hosts = list(HOSTS)

    if mode == "off":
        return False

    for pattern in hosts:
        pattern = pattern.lower().rstrip(".")

        # Wildcard pattern: *.example.com
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if hostname.endswith(suffix) and hostname != suffix[1:]:
                return mode == "blacklist"
            continue

        # Exact match
        if hostname == pattern:
            return mode == "blacklist"

        # Subdomain match (e.g., "github.com" matches "api.github.com")
        if hostname.endswith("." + pattern):
            return mode == "blacklist"

    # No match found
    return mode == "whitelist"


def reload_rules(*_args) -> None:
    """Reload MODE and HOSTS atomically from RULES_FILE (triggered by SIGHUP)."""
    global MODE, HOSTS
    if not RULES_FILE:
        return
    try:
        with open(RULES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        new_mode = data.get("mode")
        new_hosts = data.get("hosts")
        if new_mode in ("off", "whitelist", "blacklist") and isinstance(new_hosts, list):
            with _STATE_LOCK:
                MODE = new_mode
                HOSTS = [str(h) for h in new_hosts]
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
            # Trim oldest half when log exceeds MAX_LOG_BYTES to prevent /tmp DoS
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
        qname, _ = parse_qname(data, 12)
        blocked = should_block(qname)
        log_query(qname, blocked)

        if blocked:
            response = make_nxdomain(data)
        else:
            response = forward(data)

        if response:
            sock.sendto(response, addr)
    except Exception:
        pass


def main():
    """Main proxy loop."""
    if RULES_FILE:
        reload_rules()
        try:
            signal.signal(signal.SIGHUP, reload_rules)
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
                pool.submit(handle_packet, sock, data, addr)
            except Exception:
                continue


if __name__ == "__main__":
    main()
