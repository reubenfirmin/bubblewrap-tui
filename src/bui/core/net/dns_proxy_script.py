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
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
import queue
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable

DNS_ALLOW_CHAIN = "BUI_DNS_ALLOW"
DNS_DENY_CHAIN = "BUI_DNS_DENY"
MAX_COMPRESSION_DEPTH = 10  # Limit recursion to prevent DoS from pointer loops
MAX_LOG_BYTES = 1024 * 1024  # 1 MiB cap to prevent host /tmp disk exhaustion
MAX_INFLIGHT_QUERIES = 64  # Bound concurrent packets to prevent UDP flood OOM
MAX_DYNAMIC_ALLOW_IPS = 1024  # Cap dynamic BUI_DNS_ALLOW entries per family
MAX_RESOLVED_HISTORY = 1024  # Cap hostname -> IPs LRU history for BUI_DNS_DENY (#370)
MAX_DENY_IPS = 2048  # Cap dynamic BUI_DNS_DENY entries per family (#370)
MIN_DYNAMIC_TTL_SECONDS = 15
MAX_DYNAMIC_TTL_SECONDS = 3600
DEFAULT_DYNAMIC_TTL_SECONDS = 300
SO_MARK = 36  # Linux SOL_SOCKET SO_MARK (requires CAP_NET_ADMIN in netns)
DNS_PROXY_MARK = 0x53  # Kernel-enforced mark distinguishing proxy from sandboxed apps
QCLASS_IN = 1
# Standard address/service QTYPEs allowed in whitelist mode unless opted in (#368):
# A(1), AAAA(28), SRV(33), SVCB(64), HTTPS(65). Blocks TXT(16)/NULL(10)/ANY(255)/CHAOS.
WHITELIST_DEFAULT_QTYPES: frozenset[int] = frozenset({1, 28, 33, 64, 65})


def _blacklist_covers_default_route(cidrs: list[str]) -> bool:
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


def _should_suppress_upstream_dns(ip_mode: str, blocked_cidrs: list[str], dns_mode: str) -> bool:
    """Match ``iptables.should_suppress_upstream_dns`` to block DNS tunneling (#357)."""
    if dns_mode == "whitelist":
        return False
    if ip_mode == "whitelist":
        return True
    if ip_mode == "blacklist":
        return _blacklist_covers_default_route(blocked_cidrs)
    return False


_VALID_DNS_LABEL_BYTES = frozenset(
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
)


def _is_non_public_ip(ip_obj: Any) -> bool:
    """Return True if ``ip_obj`` is non-global, IPv4-mapped, private, loopback, link-local, site-local, multicast, unspecified, or reserved (#311)."""
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        return True
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or getattr(ip_obj, "is_site_local", False)
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    ):
        return True
    return False


def _is_valid_ascii_dns_label(label: str) -> bool:
    """Return True iff ``label`` is 1..63 ASCII bytes in ``[a-zA-Z0-9_-]`` (#311)."""
    if not label or len(label) > 63:
        return False
    try:
        raw = label.encode("ascii")
    except UnicodeEncodeError:
        return False
    return all(b in _VALID_DNS_LABEL_BYTES for b in raw)


def _normalize_domain_pattern(raw: str) -> str:
    """Normalize and strictly validate a hostname, ``*.domain``, or exact ``=domain`` pattern (#311, #368).

    Rejects leading dots (``.evil.com``), empty labels (``..``), bare/misplaced
    wildcards (``*``, ``*.``, ``a.*.b``, ``*foo.com``), and invalid label chars.
    Returns ``""`` if invalid.
    """
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip().lower()
    if not cleaned or any(c.isspace() for c in cleaned) or "/" in cleaned:
        return ""
    # Allow at most one trailing root dot (e.g. "example.com."), never ".." or "."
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
    raw_labels = body.split(".")
    ascii_labels: list[str] = []
    for lbl in raw_labels:
        if not lbl:
            return ""
        if any(ord(ch) > 0x7F for ch in lbl):
            try:
                lbl = lbl.encode("idna").decode("ascii").lower()
            except UnicodeError:
                return ""
        if not _is_valid_ascii_dns_label(lbl):
            return ""
        ascii_labels.append(lbl)
    norm_body = ".".join(ascii_labels)
    if len(norm_body) > 253:
        return ""
    return f"{prefix}{norm_body}"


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
    *,
    allow_compression: bool = True,
) -> tuple[str, int, bool]:
    """Strictly parse a DNS name from ``data`` starting at ``offset`` (#311).

    Returns ``(hostname, next_offset, is_valid)``. Rejects compression cycles,
    header/forward compression pointers (enforcing ``12 <= pointer < offset``),
    compression pointers in queries when ``allow_compression=False``, excessive
    depth, reserved label bits (0x40/0x80), truncated labels/pointers, embedded
    dots (``0x2E``) or bytes outside ``[A-Za-z0-9_-]``, and names exceeding 253 bytes.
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
            if not allow_compression:
                return "", offset, False
            if offset + 2 > len(data):
                return "", offset, False
            pointer = struct.unpack("!H", data[offset : offset + 2])[0] & 0x3FFF
            # Reject pointers into the 12-byte header and forward/self pointers (#311)
            if pointer < 12 or pointer >= offset or pointer >= len(data):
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
        if not raw_label or any(b not in _VALID_DNS_LABEL_BYTES for b in raw_label):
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


def parse_query_question(data: bytes) -> tuple[str, int, int, bool]:
    """Validate and extract ``(qname, qtype, qclass, is_valid)`` from a DNS query (#311, #368).

    Enforces ``QR=0``, ``qdcount=1``, ``ancount=0``, ``nscount=0``, ``arcount <= 1``,
    no trailing bytes when ``arcount == 0``, and a single well-formed EDNS0 ``OPT``
    record (root name ``0x00``, type 41, exact length) with no trailing bytes when
    ``arcount == 1``.
    """
    if len(data) < 12:
        return "", 0, 0, False
    flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHH", data[2:12])
    if (flags & 0x8000) != 0 or qdcount != 1 or ancount != 0 or nscount != 0 or arcount > 1:
        return "", 0, 0, False
    qname, next_off, ok = parse_qname(data, 12, allow_compression=False)
    if not ok or next_off + 4 > len(data):
        return "", 0, 0, False
    qtype, qclass = struct.unpack("!HH", data[next_off : next_off + 4])
    tail_off = next_off + 4
    if arcount == 0:
        if tail_off != len(data):
            return "", 0, 0, False
    else:
        # Must be a single well-formed EDNS0 OPT RR (RFC 6891):
        # NAME=0x00 (1 byte), TYPE=41 (2), CLASS=udp_size (2), TTL=ext_flags (4), RDLENGTH (2), RDATA
        if tail_off + 11 > len(data) or data[tail_off] != 0:
            return "", 0, 0, False
        opt_type, _udp_size, _ext_flags, rdlength = struct.unpack(
            "!HHIH", data[tail_off + 1 : tail_off + 11]
        )
        if opt_type != 41 or tail_off + 11 + rdlength != len(data):
            return "", 0, 0, False
    return qname, qtype, qclass, True


def parse_query(data: bytes) -> tuple[str, bool]:
    """Validate and extract the single question hostname from a DNS query packet."""
    qname, _qtype, _qclass, ok = parse_query_question(data)
    return qname, ok


def validate_response(query: bytes, response: bytes) -> bool:
    """Strictly verify that ``response`` matches ``query`` (TXID, QR=1, single matching question)."""
    if len(query) < 12 or len(response) < 12:
        return False
    if response[0:2] != query[0:2]:
        return False
    qname, qtype, qclass, q_ok = parse_query_question(query)
    if not q_ok:
        return False
    rflags, rqdcount = struct.unpack("!HH", response[2:6])
    if (rflags & 0x8000) == 0 or rqdcount != 1:
        return False
    rname, roff, r_ok = parse_qname(response, 12)
    if not r_ok or roff + 4 > len(response):
        return False
    rtype, rclass = struct.unpack("!HH", response[roff : roff + 4])
    return (
        rname.lower().rstrip(".") == qname.lower().rstrip(".")
        and rtype == qtype
        and rclass == qclass
    )


def _parse_response_answers_with_names(
    response: bytes,
    *,
    expected_qname: str | None = None,
    deny_hosts: list[str] | None = None,
    allowed_hosts: list[str] | None = None,
    block_lan_recon: bool = True,
) -> tuple[list[str], list[str], bool, dict[str, int], dict[str, int], frozenset[str]]:
    """Parse answer RRs following only the queried name's CNAME chain (#258, #311).

    Returns ``(ipv4s, ipv6s, hit_denied_cname, v4_ttls, v6_ttls, authorized_names)``.
    Unrelated answer records not owned by the queried name or its CNAME chain
    are ignored. Fails closed (``hit_denied_cname=True``) if:
    - ``ancount > 64`` or any answer RR / CNAME target is truncated or malformed
    - the CNAME chain exceeds ``max_chain_nodes`` (16)
    - any CNAME target matches ``deny_hosts``
    - any CNAME target is a LAN-recon name (``.local``, ``.in-addr.arpa``,
      ``.ip6.arpa``, ``.home.arpa``) unless explicitly matched by ``allowed_hosts``
    """
    ipv4s: list[str] = []
    ipv6s: list[str] = []
    v4_ttls: dict[str, int] = {}
    v6_ttls: dict[str, int] = {}
    if len(response) < 12:
        return ipv4s, ipv6s, False, v4_ttls, v6_ttls, frozenset()

    flags, qdcount, ancount = struct.unpack("!HHH", response[2:8])
    if (flags & 0x8000) == 0 or qdcount != 1:
        return ipv4s, ipv6s, False, v4_ttls, v6_ttls, frozenset()
    rcode = flags & 0x000F

    qname_raw, offset, ok = parse_qname(response, 12)
    if not ok or offset + 4 > len(response):
        return ipv4s, ipv6s, False, v4_ttls, v6_ttls, frozenset()
    offset += 4

    qname = qname_raw.lower().rstrip(".")
    if expected_qname is not None and qname != _normalize_domain_pattern(expected_qname):
        return ipv4s, ipv6s, False, v4_ttls, v6_ttls, frozenset()

    if ancount > 64:
        return [], [], True, {}, {}, frozenset()

    cnames: dict[str, list[str]] = {}
    a_records: list[tuple[str, str, int]] = []
    aaaa_records: list[tuple[str, str, int]] = []

    for _ in range(ancount):
        if offset >= len(response):
            return [], [], True, {}, {}, frozenset()
        if response[offset] == 0:
            owner = ""
            offset += 1
        else:
            rr_name, offset, ok = parse_qname(response, offset)
            if not ok:
                return [], [], True, {}, {}, frozenset()
            owner = rr_name.lower().rstrip(".")
        if offset + 10 > len(response):
            return [], [], True, {}, {}, frozenset()
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", response[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(response):
            return [], [], True, {}, {}, frozenset()
        rdata_offset = offset
        rdata = response[offset : offset + rdlength]
        offset += rdlength
        if rclass != 1 or not owner:
            continue
        if rtype == 5:
            cname_target, cname_end, cname_ok = parse_qname(response, rdata_offset)
            if not cname_ok or cname_end != rdata_offset + rdlength:
                return [], [], True, {}, {}, frozenset()
            cnames.setdefault(owner, []).append(cname_target.lower().rstrip("."))
        elif rtype == 1 and rdlength == 4:
            a_records.append((owner, socket.inet_ntop(socket.AF_INET, rdata), int(ttl)))
        elif rtype == 28 and rdlength == 16:
            aaaa_records.append((owner, socket.inet_ntop(socket.AF_INET6, rdata), int(ttl)))

    # Walk CNAME chain starting strictly from qname (fail-closed if chain exceeds cap,
    # even on non-zero RCODE negative responses carrying CNAMEs, #258).
    authorized_names: set[str] = {qname}
    frontier: list[str] = [qname]
    max_chain_nodes = 16
    deny_patterns = deny_hosts or []
    allow_patterns = allowed_hosts or []

    while frontier:
        cur = frontier.pop(0)
        for target in cnames.get(cur, ()):
            if any(matches_pattern(target, pat) for pat in deny_patterns):
                return [], [], True, {}, {}, frozenset()
            if block_lan_recon and DnsProxy._is_lan_recon_hostname(target):
                if not any(matches_pattern(target, pat) for pat in allow_patterns):
                    return [], [], True, {}, {}, frozenset()
            if target not in authorized_names:
                if len(authorized_names) >= max_chain_nodes:
                    return [], [], True, {}, {}, frozenset()
                authorized_names.add(target)
                frontier.append(target)

    # Never grant firewall IPs from non-NOERROR (failed/negative) responses (#258).
    if rcode != 0:
        return [], [], False, {}, {}, frozenset(authorized_names)

    for owner, ip, ttl in a_records:
        if owner in authorized_names:
            if ip not in ipv4s:
                ipv4s.append(ip)
            v4_ttls[ip] = min(v4_ttls[ip], ttl) if ip in v4_ttls else ttl
    for owner, ip, ttl in aaaa_records:
        if owner in authorized_names:
            if ip not in ipv6s:
                ipv6s.append(ip)
            v6_ttls[ip] = min(v6_ttls[ip], ttl) if ip in v6_ttls else ttl

    return ipv4s, ipv6s, False, v4_ttls, v6_ttls, frozenset(authorized_names)


def _parse_response_answers(
    response: bytes,
    *,
    expected_qname: str | None = None,
    deny_hosts: list[str] | None = None,
    allowed_hosts: list[str] | None = None,
    block_lan_recon: bool = True,
) -> tuple[list[str], list[str], bool, dict[str, int], dict[str, int]]:
    """Parse answer RRs following only the queried name's CNAME chain (5-tuple view)."""
    ipv4s, ipv6s, hit_denied, v4_ttls, v6_ttls, _names = _parse_response_answers_with_names(
        response,
        expected_qname=expected_qname,
        deny_hosts=deny_hosts,
        allowed_hosts=allowed_hosts,
        block_lan_recon=block_lan_recon,
    )
    return ipv4s, ipv6s, hit_denied, v4_ttls, v6_ttls


def extract_response_ips(
    response: bytes,
    *,
    expected_qname: str | None = None,
    deny_hosts: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Extract A (IPv4) and AAAA (IPv6) record addresses along the queried name's CNAME chain."""
    ipv4s, ipv6s, _hit_denied, _v4_ttls, _v6_ttls = _parse_response_answers(
        response,
        expected_qname=expected_qname,
        deny_hosts=deny_hosts,
    )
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
    _, qend, ok = parse_qname(query, 12, allow_compression=False)
    if not ok or qend + 4 > len(query):
        return txn_id + struct.pack("!H", 0x8181) + struct.pack("!HHHH", 0, 0, 0, 0)
    question = query[12 : qend + 4]
    return txn_id + flags + counts + question


def make_nxdomain(query: bytes) -> bytes:
    """Build NXDOMAIN response for a DNS query."""
    return make_error_response(query, rcode=3)


def matches_pattern(hostname: str, pattern: str) -> bool:
    """Return True if normalized ``hostname`` matches exact (``=host``), exact+subdomain, or wildcard ``*.host``."""
    norm_host = _normalize_domain_pattern(hostname)
    norm_pat = _normalize_domain_pattern(pattern)
    if not norm_host or not norm_pat or norm_host.startswith(("=", "*.")):
        return False
    if norm_pat.startswith("="):
        return norm_host == norm_pat[1:]
    if norm_pat.startswith("*."):
        suffix = norm_pat[1:]  # ".example.com"
        return norm_host.endswith(suffix) and norm_host != suffix[1:]
    return norm_host == norm_pat or norm_host.endswith("." + norm_pat)


def _acquire_lock_with_deadline(
    lock: threading.Lock,
    deadline: float | None,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> bool:
    if deadline is None:
        lock.acquire()
        return True
    rem = deadline - clock()
    if rem <= 0:
        return False
    return lock.acquire(timeout=rem)


class GrantTable:
    """Manages dynamic ``BUI_DNS_ALLOW`` firewall grants, TTL expiry, eviction, and pending removals (#272).

    Accepts injectable ``clock`` and firewall callbacks so expiry, eviction,
    and rollback retries are deterministically testable without wall-clock sleeps.
    """

    def __init__(
        self,
        *,
        has_family: Callable[[bool], bool],
        run_ipt: Callable[[bool, list[str], float | None], bool],
        rule_exists: Callable[[bool, str, float | None], bool | None],
        is_ip_blacklisted: Callable[[Any], bool],
        clock: Callable[[], float] = time.monotonic,
        max_entries: int | None = None,
    ) -> None:
        self._has_family = has_family
        self._run_ipt = run_ipt
        self._rule_exists = rule_exists
        self._is_ip_blacklisted = is_ip_blacklisted
        self._clock = clock
        self._max_entries = max_entries
        self.lock = threading.Lock()
        self.allowed_v4: OrderedDict[str, float] = OrderedDict()
        self.allowed_v6: OrderedDict[str, float] = OrderedDict()
        self.grant_seq: int = 0
        self.flush_seq: int = 0
        self.grant_seqs: dict[tuple[bool, str], int] = {}
        self.pending_removals: dict[tuple[bool, str], int] = {}
        self._inflight_ops: dict[tuple[bool, str], threading.Event] = {}
        self._deferred_rollbacks: deque[list[tuple[bool, str, int | None]]] = deque()
        self._deferred_revokes: deque[tuple[list[str], list[str]]] = deque()
        self._drain_lock = threading.Lock()
        self._drain_active = False
        self._drain_needed = False

    def _effective_max_entries(self) -> int:
        return MAX_DYNAMIC_ALLOW_IPS if self._max_entries is None else self._max_entries

    def _try_claim_ip_slot_locked(self, key: tuple[bool, str]) -> threading.Event | None:
        """Claim an exclusive per-IP in-flight slot if free (caller holds ``self.lock``, #417)."""
        existing = self._inflight_ops.get(key)
        if existing is not None and not existing.is_set():
            return None
        ev = threading.Event()
        self._inflight_ops[key] = ev
        return ev

    def _release_ip_slot(
        self,
        key: tuple[bool, str],
        ev: threading.Event,
        *,
        deadline: float | None = None,
    ) -> None:
        """Release a per-IP in-flight slot without blocking past ``deadline`` (#417, #418)."""
        ev.set()
        if deadline is None:
            with self.lock:
                if self._inflight_ops.get(key) is ev:
                    self._inflight_ops.pop(key, None)
        elif _acquire_lock_with_deadline(self.lock, deadline, clock=self._clock):
            try:
                if self._inflight_ops.get(key) is ev:
                    self._inflight_ops.pop(key, None)
            finally:
                self.lock.release()

    def _prune_stale_inflight_locked(self) -> None:
        """Remove completed set-Event entries left behind by timed-out slot releases (#418)."""
        for k in [k for k, ev in self._inflight_ops.items() if ev.is_set()]:
            self._inflight_ops.pop(k, None)

    def _apply_rollback_batch_locked(self, batch: list[tuple[bool, str, int | None]]) -> None:
        for is_v6, norm, seq in batch:
            cache = self.allowed_v6 if is_v6 else self.allowed_v4
            if seq is None:
                self.grant_seq += 1
                eff_seq = self.grant_seq
                cache.pop(norm, None)
                self.grant_seqs.pop((is_v6, norm), None)
            else:
                eff_seq = seq
                if self.grant_seqs.get((is_v6, norm)) == seq:
                    cache.pop(norm, None)
                    self.grant_seqs.pop((is_v6, norm), None)
            if eff_seq > self.pending_removals.get((is_v6, norm), 0):
                self.pending_removals[(is_v6, norm)] = eff_seq

    def _apply_deferred_queues_locked(self) -> None:
        """Reconcile lock-free deferred rollbacks/revokes queued by deadline-bounded workers (#418)."""
        while self._deferred_rollbacks:
            self._apply_rollback_batch_locked(self._deferred_rollbacks.popleft())
        while self._deferred_revokes:
            ipv4s, ipv6s = self._deferred_revokes.popleft()
            for is_v6, ips, cache in ((False, ipv4s, self.allowed_v4), (True, ipv6s, self.allowed_v6)):
                for raw in ips:
                    try:
                        norm = str(ipaddress.ip_address(raw))
                    except ValueError:
                        continue
                    cache.pop(norm, None)
                    self.grant_seqs.pop((is_v6, norm), None)
                    self.grant_seq += 1
                    self.pending_removals[(is_v6, norm)] = self.grant_seq

    def _record_pending_or_defer(
        self,
        batch: list[tuple[bool, str, int | None]],
        *,
        deadline: float | None = None,
    ) -> None:
        if not batch:
            return
        if deadline is None:
            with self.lock:
                self._apply_rollback_batch_locked(batch)
        elif _acquire_lock_with_deadline(self.lock, deadline, clock=self._clock):
            try:
                self._apply_rollback_batch_locked(batch)
            finally:
                self.lock.release()
        else:
            self._deferred_rollbacks.append(list(batch))

    def flush(self) -> bool:
        """Clear ``BUI_DNS_ALLOW`` rules and cache without holding locks across ``iptables`` (#193, #368)."""
        with self.lock:
            self._apply_deferred_queues_locked()
            self._prune_stale_inflight_locked()
            self.flush_seq += 1
            snap_seq = self.grant_seq
            inflight_at_start = {
                k for k, ev in self._inflight_ops.items() if not ev.is_set()
            }
            active = {
                False: self._has_family(False),
                True: self._has_family(True),
            }

        flush_ok: dict[bool, bool] = {}
        for is_v6 in (False, True):
            if not active[is_v6]:
                flush_ok[is_v6] = True
            else:
                flush_ok[is_v6] = bool(self._run_ipt(is_v6, ["-F", DNS_ALLOW_CHAIN], None))

        all_ok = True
        with self.lock:
            for is_v6, cache in ((False, self.allowed_v4), (True, self.allowed_v6)):
                if flush_ok[is_v6]:
                    for ip in [
                        ip for ip in list(cache) if self.grant_seqs.get((is_v6, ip), 0) <= snap_seq
                    ]:
                        cache.pop(ip, None)
                    for k in [
                        k for k, seq in list(self.grant_seqs.items()) if k[0] == is_v6 and seq <= snap_seq
                    ]:
                        self.grant_seqs.pop(k, None)
                    for k in [
                        k
                        for k, seq in list(self.pending_removals.items())
                        if k[0] == is_v6 and seq <= snap_seq and k not in inflight_at_start
                    ]:
                        self.pending_removals.pop(k, None)
                else:
                    all_ok = False
        return all_ok

    def delete_rule(self, is_v6: bool, ip: str, *, timeout: float | None = None) -> bool:
        """Delete all ``BUI_DNS_ALLOW`` rules for ``ip`` via bounded ``-D``/``-C`` loop (#193, #417)."""
        suffix = "/128" if is_v6 else "/32"
        cidr = f"{ip}{suffix}"
        op_deadline = (self._clock() + timeout) if timeout is not None else None
        still_exists: bool | None = None
        for _ in range(8):
            rem = (op_deadline - self._clock()) if op_deadline is not None else None
            if rem is not None and rem <= 0:
                return False
            deleted = self._run_ipt(is_v6, ["-D", DNS_ALLOW_CHAIN, "-d", cidr, "-j", "ACCEPT"], rem)
            rem = (op_deadline - self._clock()) if op_deadline is not None else None
            if rem is not None and rem <= 0:
                return False
            still_exists = self._rule_exists(is_v6, cidr, rem)
            if not deleted or still_exists is not True:
                break
        return still_exists is False

    def drain_pending_removals(self, *, timeout: float | None = 2.0) -> None:
        """Retry deferred removals without holding ``self.lock`` across ``iptables`` (#193, #417, #418)."""
        with self.lock:
            self._apply_deferred_queues_locked()
            snapshot = list(self.pending_removals.items())

        for (is_v6, ip_norm), req_seq in snapshot:
            key = (is_v6, ip_norm)
            with self.lock:
                if self.grant_seqs.get(key, 0) > req_seq or not self._has_family(is_v6):
                    if self.pending_removals.get(key) == req_seq:
                        self.pending_removals.pop(key, None)
                    continue
                slot_ev = self._try_claim_ip_slot_locked(key)
                if slot_ev is None:
                    # Active allow_ips/prune/revoke owns this IP; retry later (#417).
                    continue
            try:
                if self.delete_rule(is_v6, ip_norm, timeout=timeout):
                    with self.lock:
                        if self.pending_removals.get(key) == req_seq:
                            self.pending_removals.pop(key, None)
            finally:
                self._release_ip_slot(key, slot_ev)

    def drain_pending_removals_async(self) -> None:
        with self._drain_lock:
            self._drain_needed = True
            if self._drain_active:
                return
            self._drain_active = True

        def _worker() -> None:
            try:
                while True:
                    with self._drain_lock:
                        if not self._drain_needed and not self._deferred_rollbacks and not self._deferred_revokes:
                            self._drain_active = False
                            return
                        self._drain_needed = False
                    self.drain_pending_removals()
            except Exception:
                with self._drain_lock:
                    self._drain_active = False

        threading.Thread(target=_worker, daemon=True).start()

    def prune_expired(self, now: float | None = None) -> None:
        """Drain pending removals and expire idle TTL entries without holding ``self.lock`` across ``iptables`` (#418)."""
        self.drain_pending_removals()
        with self.lock:
            self._prune_stale_inflight_locked()
        ts = self._clock() if now is None else now
        for is_v6 in (False, True):
            if not self._has_family(is_v6):
                continue
            with self.lock:
                cache = self.allowed_v6 if is_v6 else self.allowed_v4
                expired_ips = [ip for ip, exp in cache.items() if exp <= ts]
            for old_ip in expired_ips:
                key = (is_v6, old_ip)
                with self.lock:
                    cache = self.allowed_v6 if is_v6 else self.allowed_v4
                    if cache.get(old_ip, ts + 1) > ts:
                        continue
                    slot_ev = self._try_claim_ip_slot_locked(key)
                    if slot_ev is None:
                        continue
                try:
                    if self.delete_rule(is_v6, old_ip, timeout=2.0):
                        with self.lock:
                            cache = self.allowed_v6 if is_v6 else self.allowed_v4
                            if cache.get(old_ip, ts + 1) <= ts:
                                cache.pop(old_ip, None)
                                self.grant_seqs.pop(key, None)
                finally:
                    self._release_ip_slot(key, slot_ev)

    def revoke_ips(self, ipv4s: list[str], ipv6s: list[str]) -> None:
        """Remove specific IPs from ``BUI_DNS_ALLOW`` outside ``_state_lock`` (#368)."""
        targets: list[tuple[bool, str, int]] = []
        with self.lock:
            self._apply_deferred_queues_locked()
            for is_v6, ips, cache in ((False, ipv4s, self.allowed_v4), (True, ipv6s, self.allowed_v6)):
                for raw in ips:
                    try:
                        norm = str(ipaddress.ip_address(raw))
                    except ValueError:
                        continue
                    cache.pop(norm, None)
                    self.grant_seqs.pop((is_v6, norm), None)
                    self.grant_seq += 1
                    seq = self.grant_seq
                    self.pending_removals[(is_v6, norm)] = seq
                    targets.append((is_v6, norm, seq))
        for is_v6, norm, seq in targets:
            key = (is_v6, norm)
            if not self._has_family(is_v6):
                with self.lock:
                    if self.pending_removals.get(key) == seq:
                        self.pending_removals.pop(key, None)
                continue
            with self.lock:
                if self.grant_seqs.get(key, 0) > seq:
                    if self.pending_removals.get(key) == seq:
                        self.pending_removals.pop(key, None)
                    continue
                slot_ev = self._try_claim_ip_slot_locked(key)
            if slot_ev is None:
                continue
            try:
                if self.delete_rule(is_v6, norm, timeout=2.0):
                    with self.lock:
                        if self.pending_removals.get(key) == seq:
                            self.pending_removals.pop(key, None)
            finally:
                self._release_ip_slot(key, slot_ev)

    def revoke_ips_async(self, ipv4s: list[str], ipv6s: list[str]) -> None:
        """Schedule non-blocking revocation off deadline-bounded request workers (#418)."""
        if self.lock.acquire(blocking=False):
            try:
                for is_v6, ips, cache in ((False, ipv4s, self.allowed_v4), (True, ipv6s, self.allowed_v6)):
                    for raw in ips:
                        try:
                            norm = str(ipaddress.ip_address(raw))
                        except ValueError:
                            continue
                        cache.pop(norm, None)
                        self.grant_seqs.pop((is_v6, norm), None)
                        self.grant_seq += 1
                        self.pending_removals[(is_v6, norm)] = self.grant_seq
            finally:
                self.lock.release()
        else:
            self._deferred_revokes.append((list(ipv4s), list(ipv6s)))
        self.drain_pending_removals_async()

    def allow_ips(
        self,
        ipv4s: list[str],
        ipv6s: list[str],
        *,
        v4_ttls: dict[str, int] | None = None,
        v6_ttls: dict[str, int] | None = None,
        now: float | None = None,
        deadline: float | None = None,
        skip_blacklist_check: bool = False,
    ) -> tuple[bool, bool]:
        """Insert approved public IPs into ``BUI_DNS_ALLOW`` with TTL expiry and LRU eviction.

        Deduplicates concurrent per-IP inserts, never holds ``self.lock`` across
        ``iptables``, and enforces ``deadline`` strictly without unbounded lock
        fallbacks (#368, #417, #418).
        Returns ``(committed_ok, should_drain_async)``.
        """
        ts = self._clock() if now is None else now
        if not _acquire_lock_with_deadline(self.lock, deadline, clock=self._clock):
            return False, False

        max_entries = self._effective_max_entries()
        requested: list[tuple[bool, str, float]] = []
        seen_requested: set[tuple[bool, str]] = set()
        expired_to_delete: list[tuple[bool, str]] = []
        try:
            self._apply_deferred_queues_locked()
            start_flush_seq = self.flush_seq
            for is_v6, ips, ttls in ((False, ipv4s, v4_ttls or {}), (True, ipv6s, v6_ttls or {})):
                if not self._has_family(is_v6):
                    continue
                cache = self.allowed_v6 if is_v6 else self.allowed_v4
                if deadline is None:
                    for old_ip, exp in list(cache.items()):
                        if exp <= ts:
                            expired_to_delete.append((is_v6, old_ip))
                for raw_ip in ips:
                    try:
                        ip_obj = ipaddress.ip_address(raw_ip)
                    except ValueError:
                        continue
                    if (ip_obj.version == 6) != is_v6:
                        continue
                    if not skip_blacklist_check and self._is_ip_blacklisted(ip_obj):
                        continue
                    norm = str(ip_obj)
                    key = (is_v6, norm)
                    if key in seen_requested:
                        continue
                    seen_requested.add(key)
                    raw_ttl = ttls.get(raw_ip, ttls.get(norm, DEFAULT_DYNAMIC_TTL_SECONDS))
                    clamped_ttl = max(MIN_DYNAMIC_TTL_SECONDS, min(int(raw_ttl), MAX_DYNAMIC_TTL_SECONDS))
                    expires_at = ts + clamped_ttl
                    requested.append((is_v6, norm, expires_at))
        finally:
            self.lock.release()

        # Perform expired cleanups outside locks when no deadline is set
        for is_v6, old_ip in expired_to_delete:
            key = (is_v6, old_ip)
            with self.lock:
                cache = self.allowed_v6 if is_v6 else self.allowed_v4
                if cache.get(old_ip, ts + 1) > ts:
                    continue
                slot_ev = self._try_claim_ip_slot_locked(key)
            if slot_ev is None:
                continue
            try:
                if self.delete_rule(is_v6, old_ip):
                    with self.lock:
                        cache = self.allowed_v6 if is_v6 else self.allowed_v4
                        if cache.get(old_ip, ts + 1) <= ts:
                            cache.pop(old_ip, None)
                            self.grant_seqs.pop(key, None)
            finally:
                self._release_ip_slot(key, slot_ev)

        added_rules: list[tuple[bool, str, int | None]] = []
        timed_out = False
        failed_insert = False
        indeterminate_appends = False
        flushed_mid_insert = False

        for is_v6, norm, expires_at in requested:
            key = (is_v6, norm)
            suffix = "/128" if is_v6 else "/32"

            # Serialize per-IP inserts so concurrent queries never append duplicate rules (#417).
            slot_ev: threading.Event | None = None
            slot_seq: int = 0
            already_cached = False
            was_pending = False
            while True:
                if not _acquire_lock_with_deadline(self.lock, deadline, clock=self._clock):
                    timed_out = True
                    break
                wait_ev: threading.Event | None = None
                try:
                    self._apply_deferred_queues_locked()
                    if self.flush_seq != start_flush_seq:
                        flushed_mid_insert = True
                        break
                    cache = self.allowed_v6 if is_v6 else self.allowed_v4
                    existing_op = self._inflight_ops.get(key)
                    if existing_op is not None and not existing_op.is_set():
                        wait_ev = existing_op
                    elif norm in cache and cache[norm] > ts:
                        cache[norm] = max(cache[norm], expires_at)
                        cache.move_to_end(norm)
                        self.grant_seq += 1
                        self.grant_seqs[key] = self.grant_seq
                        self.pending_removals.pop(key, None)
                        already_cached = True
                        break
                    else:
                        slot_ev = threading.Event()
                        self._inflight_ops[key] = slot_ev
                        self.grant_seq += 1
                        slot_seq = self.grant_seq
                        was_pending = key in self.pending_removals
                        if norm in cache:
                            # Expired entry retained after an indeterminate prune/delete: force
                            # a -C probe so a deleted rule is re-added while a still-present
                            # rule is reused without duplication (#417).
                            cache.pop(norm, None)
                            self.grant_seqs.pop(key, None)
                            if slot_seq > self.pending_removals.get(key, 0):
                                self.pending_removals[key] = slot_seq
                            was_pending = True
                        break
                finally:
                    self.lock.release()

                if deadline is not None:
                    rem = deadline - self._clock()
                    if rem <= 0 or not wait_ev.wait(timeout=rem):
                        timed_out = True
                        break
                else:
                    wait_ev.wait()

            if timed_out or flushed_mid_insert:
                break
            if already_cached:
                continue

            assert slot_ev is not None
            evict_candidates: list[tuple[str, int, threading.Event | None]] = []
            try:
                reused_existing = False
                if was_pending:
                    chk_rem = (deadline - self._clock()) if deadline is not None else None
                    if chk_rem is not None and chk_rem <= 0:
                        timed_out = True
                        break
                    exists = self._rule_exists(is_v6, f"{norm}{suffix}", chk_rem)
                    if deadline is not None and self._clock() >= deadline:
                        timed_out = True
                        break
                    if exists is True:
                        reused_existing = True
                    elif exists is None:
                        self._record_pending_or_defer([(is_v6, norm, slot_seq)], deadline=deadline)
                        failed_insert = True
                        break

                if not reused_existing:
                    rem = (deadline - self._clock()) if deadline is not None else None
                    if rem is not None and rem <= 0:
                        timed_out = True
                        break
                    ok = self._run_ipt(
                        is_v6,
                        ["-A", DNS_ALLOW_CHAIN, "-d", f"{norm}{suffix}", "-j", "ACCEPT"],
                        rem,
                    )
                else:
                    ok = True

                if not _acquire_lock_with_deadline(self.lock, deadline, clock=self._clock):
                    # Record rollback using pre-allocated slot_seq BEFORE releasing slot_ev
                    # so waking waiters see was_pending=True and newer grants are never clobbered (#417, #418).
                    self._record_pending_or_defer([(is_v6, norm, slot_seq)], deadline=deadline)
                    timed_out = True
                    break
                try:
                    self.grant_seq += 1
                    seq = self.grant_seq
                    if self.flush_seq != start_flush_seq:
                        self.pending_removals[key] = max(self.pending_removals.get(key, 0), seq)
                        flushed_mid_insert = True
                        break
                    if deadline is not None and self._clock() >= deadline:
                        self.pending_removals[key] = max(self.pending_removals.get(key, 0), seq)
                        timed_out = True
                        break
                    if not ok:
                        # Record pending removal BEFORE releasing slot_ev, roll back partial grants,
                        # and return committed_ok=False even when deadline is None (#417).
                        self.pending_removals[key] = max(self.pending_removals.get(key, 0), seq)
                        failed_insert = True
                        break

                    cache = self.allowed_v6 if is_v6 else self.allowed_v4
                    cache[norm] = expires_at
                    self.grant_seqs[key] = seq
                    self.pending_removals.pop(key, None)
                    added_rules.append((is_v6, norm, seq))
                    while len(cache) > max_entries:
                        old_ip = next(iter(cache))
                        if old_ip == norm:
                            break
                        old_key = (is_v6, old_ip)
                        cache.pop(old_ip, None)
                        self.grant_seqs.pop(old_key, None)
                        self.grant_seq += 1
                        evict_seq = self.grant_seq
                        self.pending_removals[old_key] = evict_seq
                        evict_slot = self._try_claim_ip_slot_locked(old_key)
                        evict_candidates.append((old_ip, evict_seq, evict_slot))
                finally:
                    self.lock.release()
            finally:
                self._release_ip_slot(key, slot_ev, deadline=deadline)

            try:
                for old_ip, evict_seq, evict_slot in evict_candidates:
                    old_key = (is_v6, old_ip)
                    if evict_slot is None:
                        # Another op owns old_ip's slot; pending_removals[old_key] is already queued.
                        indeterminate_appends = True
                        continue
                    try:
                        ev_rem = (deadline - self._clock()) if deadline is not None else None
                        if ev_rem is not None and ev_rem <= 0:
                            timed_out = True
                            break
                        evicted = self.delete_rule(is_v6, old_ip, timeout=ev_rem)
                        if evicted:
                            if deadline is None:
                                with self.lock:
                                    if self.pending_removals.get(old_key) == evict_seq:
                                        self.pending_removals.pop(old_key, None)
                            elif _acquire_lock_with_deadline(self.lock, deadline, clock=self._clock):
                                try:
                                    if self.pending_removals.get(old_key) == evict_seq:
                                        self.pending_removals.pop(old_key, None)
                                finally:
                                    self.lock.release()
                            if deadline is not None and self._clock() >= deadline:
                                timed_out = True
                                break
                        else:
                            indeterminate_appends = True
                            if deadline is not None:
                                timed_out = True
                                break
                    finally:
                        self._release_ip_slot(old_key, evict_slot, deadline=deadline)
            finally:
                for rem_ip, _rem_seq, rem_slot in evict_candidates:
                    if rem_slot is not None and not rem_slot.is_set():
                        self._release_ip_slot((is_v6, rem_ip), rem_slot, deadline=deadline)
            if timed_out or flushed_mid_insert or failed_insert:
                break

        if timed_out or flushed_mid_insert or failed_insert:
            self._record_pending_or_defer(added_rules, deadline=deadline)

        committed_ok = (not timed_out) and (not flushed_mid_insert) and (not failed_insert)
        return committed_ok, (timed_out or flushed_mid_insert or failed_insert or indeterminate_appends)


class _ReloadCoordinator:
    """Single owner of reload flush, retry, and generation acknowledgement (#272).

    Separates firewall flush success from acknowledgement-file publication so a
    transient rename/write ``OSError`` retains ``pending_ack_generation`` for
    ack-only retries without repeating a successful firewall flush, while a
    newer reload generation cleanly supersedes any stale pending ack.
    """

    def __init__(
        self,
        *,
        flush_fn: Callable[[], bool],
        write_ack_fn: Callable[[Any], bool | None],
    ) -> None:
        self._flush_fn = flush_fn
        self._write_ack_fn = write_ack_fn
        self._lock = threading.Lock()
        self._ack_lock = threading.Lock()
        self._epoch: int = 0
        self.pending_flush_retry: bool = False
        self.pending_ack_generation: Any = None

    def flush_and_ack(self, generation: Any) -> bool:
        """Record a newly loaded generation, flush dynamic grants, and publish ack if still current."""
        with self._lock:
            self._epoch += 1
            my_epoch = self._epoch
            self.pending_flush_retry = True
            self.pending_ack_generation = generation
        return self._run_attempt(my_epoch, generation, need_flush=True)

    def has_pending_work(self) -> bool:
        with self._lock:
            return bool(self.pending_flush_retry or self.pending_ack_generation is not None)

    def request_flush_retry(self) -> None:
        """Schedule a flush retry under lock and invalidate any in-flight flush attempt (#370)."""
        with self._lock:
            self._epoch += 1
            self.pending_flush_retry = True

    def retry_pending_flush(self) -> bool:
        """Retry pending firewall flush and/or unacknowledged ack publication (#272)."""
        with self._lock:
            if not self.pending_flush_retry and self.pending_ack_generation is None:
                return True
            my_epoch = self._epoch
            target_gen = self.pending_ack_generation
            need_flush = self.pending_flush_retry
        return self._run_attempt(my_epoch, target_gen, need_flush=need_flush)

    def _publish_ack(self, expected_epoch: int, target_gen: Any) -> bool:
        """Serialize ack publication and retain ``pending_ack_generation`` on failure."""
        if target_gen is None:
            return True
        with self._ack_lock:
            with self._lock:
                if self._epoch != expected_epoch:
                    return False
            try:
                published = self._write_ack_fn(target_gen)
            except OSError:
                published = False
            ack_ok = published is not False
            with self._lock:
                if self._epoch != expected_epoch:
                    return False
                if ack_ok:
                    self.pending_ack_generation = None
                    return True
                self.pending_ack_generation = target_gen
                return False

    def _run_attempt(self, expected_epoch: int, target_gen: Any, *, need_flush: bool) -> bool:
        if need_flush:
            flushed_ok = self._flush_fn()
            with self._lock:
                if self._epoch != expected_epoch:
                    # A newer reload arrived mid-flush; leave state & ack strictly to it.
                    return False
                if not flushed_ok:
                    self.pending_flush_retry = True
                    self.pending_ack_generation = target_gen
                    return False
                # Firewall flush succeeded — do not repeat flush on subsequent ack retries.
                self.pending_flush_retry = False
                self.pending_ack_generation = target_gen
        return self._publish_ack(expected_epoch, target_gen)


class DnsProxy:
    """Stateful filtering DNS proxy with live SIGHUP reload, logging, and BUI_DNS_ALLOW updates.

    Lock ordering (strictly top-down to prevent deadlocks):
      ``_reload_coordinator._lock`` -> never held while acquiring ``_state_lock`` or ``_allow_lock``
      ``_state_lock`` -> ``_allow_lock`` (``GrantTable.lock``)
      ``_log_lock`` -> independent leaf lock
    """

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
        v4_is_multicall: bool | None = None,
        v6_is_multicall: bool | None = None,
        blocked_cidrs: list[str] | None = None,
        allowed_cidrs: list[str] | None = None,
        ip_mode: str = "off",
        max_log_bytes: int = MAX_LOG_BYTES,
        expiry_interval: float = 2.0,
        ready_file: str = "",
        ready_fd: int | None = None,
        upstream_timeout: float = 5.0,
        bind_host: str = "127.0.0.1",
        bind_port: int = 53,
        allowed_qtypes: list[int] | set[int] | frozenset[int] | None = None,
    ) -> None:
        self.upstream_dns = str(upstream_dns)
        self.upstream_port = int(upstream_port)
        self.mode = str(mode)
        self.ip_mode = str(ip_mode or "off")
        self.hosts: list[str] = [h for h in (_normalize_domain_pattern(x) for x in (hosts or [])) if h]
        self.deny_hosts: list[str] = [h for h in (_normalize_domain_pattern(x) for x in (deny_hosts or [])) if h]
        self.rules_file = str(rules_file or "")
        self.log_file = str(log_file or "")
        self.iptables_path = str(iptables_path or "")
        self.ip6tables_path = str(ip6tables_path or "")
        v4_hint = bool(self.iptables_path and "multi" in os.path.basename(self.iptables_path))
        v6_hint = bool(self.ip6tables_path and "multi" in os.path.basename(self.ip6tables_path))
        if v4_is_multicall is not None:
            self.v4_is_multicall = bool(v4_is_multicall)
        else:
            self.v4_is_multicall = v4_hint if (v4_hint or v6_hint) else bool(is_multicall)
        if v6_is_multicall is not None:
            self.v6_is_multicall = bool(v6_is_multicall)
        else:
            self.v6_is_multicall = v6_hint if (v4_hint or v6_hint) else bool(is_multicall)
        self.is_multicall = bool(self.v4_is_multicall or self.v6_is_multicall)
        self.blocked_cidrs: list[str] = [str(c) for c in (blocked_cidrs or [])]
        self.allowed_cidrs: list[str] = [str(c) for c in (allowed_cidrs or [])]
        self.max_log_bytes = int(max_log_bytes)
        self.expiry_interval = max(0.05, float(expiry_interval))
        self.ready_file = str(ready_file or "")
        self.ready_fd = ready_fd
        self.upstream_timeout = max(0.05, float(upstream_timeout))
        self.bind_host = str(bind_host or "127.0.0.1")
        self.bind_port = int(bind_port)
        self.allowed_qtypes: frozenset[int] = (
            frozenset(int(q) for q in allowed_qtypes)
            if allowed_qtypes is not None
            else WHITELIST_DEFAULT_QTYPES
        )

        self._state_lock = threading.Lock()
        self._deny_lock = threading.Lock()
        self._deny_sync_exec_lock = threading.Lock()
        self._deny_sync_lock = threading.Lock()
        self._deny_sync_active = False
        self._deny_sync_needed = False
        self._resolved_history: OrderedDict[str, tuple[set[str], set[str]]] = OrderedDict()
        self._denied_v4: set[str] = set()
        self._denied_v6: set[str] = set()
        self._log_lock = threading.Lock()
        self._log_queue: queue.Queue[str] = queue.Queue(maxsize=1024)
        self._log_writer_started: bool = False
        self._log_writer_start_lock = threading.Lock()
        self._reload_event = threading.Event()
        self._stop_event = threading.Event()
        self._udp_sock: socket.socket | None = None
        self._tcp_sock: socket.socket | None = None
        self.bound_port: int | None = None
        self._inflight_sem = threading.Semaphore(MAX_INFLIGHT_QUERIES)
        self._tcp_inflight_sem = threading.BoundedSemaphore(4)
        self._generation: int = 0
        self._blocked_nets_v4, self._blocked_nets_v6 = _compile_blocked_networks(self.blocked_cidrs)
        self._allowed_nets_v4, self._allowed_nets_v6 = _compile_blocked_networks(self.allowed_cidrs)

        self._grants = GrantTable(
            has_family=lambda is_v6: self._ipt_base_cmd(is_v6) is not None,
            run_ipt=lambda is_v6, args, timeout: self._run_ipt(is_v6, args, timeout=timeout),
            rule_exists=lambda is_v6, cidr, timeout: self._rule_exists(is_v6, cidr, timeout=timeout),
            is_ip_blacklisted=self._is_ip_blacklisted_locked,
        )
        self._allow_lock = self._grants.lock
        self._allowed_v4 = self._grants.allowed_v4
        self._allowed_v6 = self._grants.allowed_v6
        self._pending_removals = self._grants.pending_removals

        self._reload_coordinator = _ReloadCoordinator(
            flush_fn=lambda: self._apply_reload_firewall_sync(),
            write_ack_fn=lambda gen: self._write_ack_atomic(gen),
        )

    @property
    def _pending_flush_retry(self) -> bool:
        return self._reload_coordinator.pending_flush_retry

    @_pending_flush_retry.setter
    def _pending_flush_retry(self, value: bool) -> None:
        self._reload_coordinator.pending_flush_retry = bool(value)

    @property
    def _pending_ack_generation(self) -> Any:
        return self._reload_coordinator.pending_ack_generation

    @_pending_ack_generation.setter
    def _pending_ack_generation(self, value: Any) -> None:
        self._reload_coordinator.pending_ack_generation = value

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
            v4_is_multicall=cfg.get("v4_is_multicall"),
            v6_is_multicall=cfg.get("v6_is_multicall"),
            blocked_cidrs=list(cfg.get("blocked_cidrs") or []),
            allowed_cidrs=list(cfg.get("allowed_cidrs") or []),
            ip_mode=str(cfg.get("ip_mode", "off")),
            ready_file=str(cfg.get("ready_file") or ""),
            ready_fd=cfg.get("ready_fd"),
            upstream_timeout=float(cfg.get("upstream_timeout", 5.0)),
            bind_host=str(cfg.get("bind_host", "127.0.0.1")),
            bind_port=int(cfg.get("bind_port", 53)),
            allowed_qtypes=cfg.get("allowed_qtypes"),
        )

    def _ipt_base_cmd(self, ipv6: bool) -> list[str] | None:
        if ipv6:
            if not self.ip6tables_path:
                return None
            return [self.ip6tables_path, "ip6tables"] if self.v6_is_multicall else [self.ip6tables_path]
        if not self.iptables_path:
            return None
        return [self.iptables_path, "iptables"] if self.v4_is_multicall else [self.iptables_path]

    def _run_ipt(self, ipv6: bool, args: list[str], *, timeout: float | None = None) -> bool:
        base = self._ipt_base_cmd(ipv6)
        if base is None:
            return False
        if timeout is not None and timeout <= 0:
            return False
        try:
            kwargs: dict[str, Any] = {
                "check": False,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if timeout is not None:
                kwargs["timeout"] = timeout
            res = subprocess.run([*base, "-w", "5", *args], **kwargs)
            return res is None or getattr(res, "returncode", 0) == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    @staticmethod
    def _acquire_lock_with_deadline(lock: threading.Lock, deadline: float | None) -> bool:
        return _acquire_lock_with_deadline(lock, deadline)

    def flush_dynamic_allowlist(self) -> bool:
        """Clear BUI_DNS_ALLOW rules and in-memory cache; return True iff every active family succeeded (#193)."""
        return self._grants.flush()

    def _write_ack_atomic(self, generation: Any) -> bool:
        """Atomically publish the reload ack generation; return False on OSError (#272)."""
        if not self.rules_file or generation is None:
            return True
        ack_path = f"{self.rules_file}.ack"
        tmp_path = f"{ack_path}.tmp.{os.getpid()}.{threading.get_ident()}"
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, str(generation).encode("utf-8"))
            finally:
                os.close(fd)
            os.replace(tmp_path, ack_path)
            return True
        except OSError:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            return False

    def _is_ip_blacklisted(self, ip_obj: Any) -> bool:
        with self._state_lock:
            return self._is_ip_blacklisted_locked(ip_obj)

    def _rule_exists(self, is_v6: bool, ip_cidr: str, *, timeout: float | None = None) -> bool | None:
        base = self._ipt_base_cmd(is_v6)
        if base is None:
            return False
        if timeout is not None and timeout <= 0:
            return None
        try:
            kwargs: dict[str, Any] = {
                "check": False,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if timeout is not None:
                kwargs["timeout"] = timeout
            res = subprocess.run(
                [*base, "-w", "5", "-C", DNS_ALLOW_CHAIN, "-d", ip_cidr, "-j", "ACCEPT"],
                **kwargs,
            )
            rc = getattr(res, "returncode", None)
            if rc == 0:
                return True
            if rc == 1:
                return False
            # Exit codes other than 0/1 (e.g. 4 = xtables lock error) are indeterminate (#193)
            return None
        except (OSError, subprocess.TimeoutExpired):
            return None

    def prune_expired(self, now: float | None = None) -> None:
        """Retry pending allowlist flushes/removals and expire idle TTL entries across both families (#193, #272)."""
        self._reload_coordinator.retry_pending_flush()
        self._grants.prune_expired(now=now)

    def _expiry_worker(self) -> None:
        while not self._stop_event.wait(self.expiry_interval):
            self.prune_expired()

    def _cname_chain_allowed_locked(
        self,
        qname: str | None,
        authorized_names: set[str] | frozenset[str] | None,
    ) -> bool:
        """Verify every traversed CNAME target against the live locked ruleset (#311)."""
        if not authorized_names:
            return True
        norm_qname = _normalize_domain_pattern(qname) if qname is not None else ""
        deny_patterns = list(self.deny_hosts)
        if self.mode == "blacklist":
            deny_patterns.extend(self.hosts)
        allow_patterns = list(self.hosts) if self.mode == "whitelist" else []
        for target in authorized_names:
            norm_target = _normalize_domain_pattern(target)
            if not norm_target:
                return False
            if norm_target == norm_qname:
                continue
            if any(matches_pattern(norm_target, pat) for pat in deny_patterns):
                return False
            if self._is_lan_recon_hostname(norm_target):
                if not any(matches_pattern(norm_target, pat) for pat in allow_patterns):
                    return False
        return True

    def _deny_rule_exists(self, is_v6: bool, ip_cidr: str, *, timeout: float | None = None) -> bool | None:
        base = self._ipt_base_cmd(is_v6)
        if base is None:
            return False
        if timeout is not None and timeout <= 0:
            return None
        try:
            kwargs: dict[str, Any] = {
                "check": False,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if timeout is not None:
                kwargs["timeout"] = timeout
            res = subprocess.run(
                [*base, "-w", "5", "-C", DNS_DENY_CHAIN, "-d", ip_cidr, "-j", "DROP"],
                **kwargs,
            )
            rc = getattr(res, "returncode", None)
            if rc == 0:
                return True
            if rc == 1:
                return False
            return None
        except (OSError, subprocess.TimeoutExpired):
            return None

    def _record_resolution_locked(
        self,
        names: set[str] | frozenset[str],
        ipv4s: list[str],
        ipv6s: list[str],
    ) -> None:
        """Track bounded LRU ``hostname -> (v4_ips, v6_ips)`` map for ``BUI_DNS_DENY`` severing (#370)."""
        valid_v4: set[str] = set()
        for raw in ipv4s:
            try:
                ip_obj = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if ip_obj.version == 4 and not ip_obj.is_loopback:
                valid_v4.add(str(ip_obj))
        valid_v6: set[str] = set()
        for raw in ipv6s:
            try:
                ip_obj = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if ip_obj.version == 6 and not ip_obj.is_loopback:
                valid_v6.add(str(ip_obj))
        if not valid_v4 and not valid_v6:
            return
        for raw_name in names:
            norm = _normalize_domain_pattern(raw_name)
            if not norm or norm.startswith(("=", "*.")):
                continue
            existing = self._resolved_history.get(norm)
            if existing is None:
                v4_set, v6_set = set(valid_v4), set(valid_v6)
                self._resolved_history[norm] = (v4_set, v6_set)
            else:
                existing[0].update(valid_v4)
                existing[1].update(valid_v6)
                self._resolved_history.move_to_end(norm)
            while len(self._resolved_history) > MAX_RESOLVED_HISTORY:
                self._resolved_history.popitem(last=False)

    def _is_host_explicitly_denied_locked(self, hostname: str) -> bool:
        """Return True if ``hostname`` matches an active blacklist or explicit deny_hosts entry."""
        if any(matches_pattern(hostname, pat) for pat in self.deny_hosts):
            return True
        if self.mode == "blacklist" and any(matches_pattern(hostname, pat) for pat in self.hosts):
            return True
        return False

    def _apply_reload_firewall_sync(self) -> bool:
        """Synchronize ``BUI_DNS_DENY`` and flush ``BUI_DNS_ALLOW``; return True iff both succeed (#370)."""
        deny_ok = self._sync_dns_deny_chain(force_reapply=True)
        allow_ok = self.flush_dynamic_allowlist()
        return bool(deny_ok and allow_ok)

    def _sync_dns_deny_chain(self, *, force_reapply: bool = False) -> bool:
        """Synchronize ``BUI_DNS_DENY`` chain to drop all known IPs of blocked hostnames (#370).

        Serialized via ``_deny_sync_exec_lock`` and generation-checked so a stale
        async snapshot cannot race with a newer block->unblock reload; never holds
        ``_state_lock`` or ``_deny_lock`` across ``iptables`` subprocesses.
        Returns ``True`` iff every required insertion and removal succeeded and
        no newer rule generation arrived mid-sync.
        """
        with self._deny_sync_exec_lock:
            with self._state_lock:
                snap_gen = self._generation
                want_v4: set[str] = set()
                want_v6: set[str] = set()
                for host, (v4s, v6s) in self._resolved_history.items():
                    if self._is_host_explicitly_denied_locked(host):
                        for ip in v4s:
                            if len(want_v4) < MAX_DENY_IPS:
                                want_v4.add(ip)
                        for ip in v6s:
                            if len(want_v6) < MAX_DENY_IPS:
                                want_v6.add(ip)

            all_ok = True
            for is_v6, want in ((False, want_v4), (True, want_v6)):
                if self._ipt_base_cmd(is_v6) is None:
                    with self._deny_lock:
                        (self._denied_v6 if is_v6 else self._denied_v4).clear()
                        (self._denied_v6 if is_v6 else self._denied_v4).update(want)
                    continue
                suffix = "/128" if is_v6 else "/32"
                with self._deny_lock:
                    current = set(self._denied_v6 if is_v6 else self._denied_v4)
                to_add = want if force_reapply else (want - current)
                to_remove = current - want

                for ip in sorted(to_add):
                    cidr = f"{ip}{suffix}"
                    exists = self._deny_rule_exists(is_v6, cidr, timeout=2.0)
                    if exists is True:
                        with self._deny_lock:
                            (self._denied_v6 if is_v6 else self._denied_v4).add(ip)
                        continue
                    if exists is None:
                        # Indeterminate check (e.g. xtables lock rc=4): retry instead of
                        # risking a duplicate DROP rule (#370).
                        all_ok = False
                        continue
                    if self._run_ipt(is_v6, ["-A", DNS_DENY_CHAIN, "-d", cidr, "-j", "DROP"], timeout=2.0):
                        with self._deny_lock:
                            (self._denied_v6 if is_v6 else self._denied_v4).add(ip)
                    else:
                        all_ok = False

                for ip in sorted(to_remove):
                    cidr = f"{ip}{suffix}"
                    still_exists: bool | None = None
                    for _ in range(8):
                        if not self._run_ipt(is_v6, ["-D", DNS_DENY_CHAIN, "-d", cidr, "-j", "DROP"], timeout=2.0):
                            still_exists = self._deny_rule_exists(is_v6, cidr, timeout=2.0)
                            break
                        still_exists = self._deny_rule_exists(is_v6, cidr, timeout=2.0)
                        if still_exists is not True:
                            break
                    if still_exists is False:
                        with self._deny_lock:
                            (self._denied_v6 if is_v6 else self._denied_v4).discard(ip)
                    else:
                        all_ok = False

            with self._state_lock:
                if self._generation != snap_gen:
                    return False
            return all_ok

    def allow_resolved_ips(
        self,
        ipv4s: list[str],
        ipv6s: list[str],
        *,
        v4_ttls: dict[str, int] | None = None,
        v6_ttls: dict[str, int] | None = None,
        now: float | None = None,
        expected_generation: int | None = None,
        qname: str | None = None,
        authorized_names: set[str] | frozenset[str] | None = None,
        deadline: float | None = None,
    ) -> bool:
        """Insert approved, non-blacklisted public IPs into BUI_DNS_ALLOW without holding ``_state_lock`` across iptables (#311, #368)."""
        if not self._acquire_lock_with_deadline(self._state_lock, deadline):
            return False

        approved_v4: list[str] = []
        approved_v6: list[str] = []
        checked_gen: int
        try:
            if expected_generation is not None and self._generation != expected_generation:
                if (
                    qname is None
                    or self.mode != "whitelist"
                    or self._should_block_locked(qname)
                    or not self._cname_chain_allowed_locked(qname, authorized_names)
                ):
                    return False
            elif authorized_names is not None:
                if not self._cname_chain_allowed_locked(qname, authorized_names):
                    return False
            if self.mode != "whitelist":
                return True

            for raw_ip in ipv4s:
                try:
                    ip_obj = ipaddress.ip_address(raw_ip)
                except ValueError:
                    continue
                if ip_obj.version == 4 and not self._is_ip_blacklisted_locked(ip_obj):
                    approved_v4.append(str(ip_obj))
            for raw_ip in ipv6s:
                try:
                    ip_obj = ipaddress.ip_address(raw_ip)
                except ValueError:
                    continue
                if ip_obj.version == 6 and not self._is_ip_blacklisted_locked(ip_obj):
                    approved_v6.append(str(ip_obj))
            checked_gen = self._generation
        finally:
            self._state_lock.release()

        if not approved_v4 and not approved_v6:
            return True

        committed, should_drain_async = self._grants.allow_ips(
            approved_v4,
            approved_v6,
            v4_ttls=v4_ttls,
            v6_ttls=v6_ttls,
            now=now,
            deadline=deadline,
            skip_blacklist_check=True,
        )

        # Post-insert generation check: if rules reloaded while iptables -A ran and
        # the hostname/IP is no longer allowed, revoke the inserted IPs fail-closed (#368).
        if committed:
            still_allowed = True
            if self._acquire_lock_with_deadline(self._state_lock, deadline):
                try:
                    if self._generation != checked_gen:
                        if (
                            self.mode != "whitelist"
                            or (qname is not None and self._should_block_locked(qname))
                            or not self._cname_chain_allowed_locked(qname, authorized_names)
                        ):
                            still_allowed = False
                        else:
                            for raw_ip in approved_v4 + approved_v6:
                                if self._is_ip_blacklisted_locked(ipaddress.ip_address(raw_ip)):
                                    still_allowed = False
                                    break
                finally:
                    self._state_lock.release()
            else:
                still_allowed = False
            if not still_allowed:
                if deadline is not None:
                    self._grants.revoke_ips_async(approved_v4, approved_v6)
                else:
                    self._grants.revoke_ips(approved_v4, approved_v6)
                committed = False

        if should_drain_async:
            self._grants.drain_pending_removals_async()
        return committed

    def _is_ip_blacklisted_locked(self, ip_obj: Any) -> bool:
        mapped = getattr(ip_obj, "ipv4_mapped", None)
        if mapped is not None:
            # IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) MUST honor IPv4 blocklists (#311)
            if any(mapped in net for net in self._blocked_nets_v4):
                return True
        blocked_nets = self._blocked_nets_v6 if ip_obj.version == 6 else self._blocked_nets_v4
        allowed_nets = self._allowed_nets_v6 if ip_obj.version == 6 else self._allowed_nets_v4
        # Explicit IP-whitelist entries override non-public and auto-discovered host/LAN blocks (#250).
        if any(ip_obj in net for net in allowed_nets):
            return False
        if any(ip_obj in net for net in blocked_nets):
            return True
        if _is_non_public_ip(ip_obj):
            return True
        return False

    def forward(self, query: bytes, *, deadline: float | None = None) -> bytes:
        """Forward DNS query to upstream server over a connected UDP socket with bounded deadline (#187, #368).

        Calling ``connect()`` instructs the kernel to reject datagrams from any
        source IP/port other than ``(self.upstream_dns, self.upstream_port)``,
        preventing local netns loopback spoofing into ``BUI_DNS_ALLOW`` (#187).
        """
        family = socket.AF_INET6 if ":" in self.upstream_dns else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, SO_MARK, DNS_PROXY_MARK)
                except OSError:
                    pass
                if deadline is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return b""
                    sock.settimeout(min(self.upstream_timeout, rem))
                else:
                    sock.settimeout(self.upstream_timeout)
                sock.connect((self.upstream_dns, self.upstream_port))
                sock.send(query)
                if deadline is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return b""
                    sock.settimeout(min(self.upstream_timeout, rem))
                response = sock.recv(4096)
                if not validate_response(query, response):
                    return b""
                return response
        except (OSError, TimeoutError):
            return b""

    def forward_tcp(self, query: bytes, *, deadline: float | None = None) -> bytes:
        """Forward a DNS query over TCP/53 with ``SO_MARK`` and a single absolute deadline (#201)."""
        family = socket.AF_INET6 if ":" in self.upstream_dns else socket.AF_INET
        effective_deadline = deadline if deadline is not None else (time.monotonic() + self.upstream_timeout)
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, SO_MARK, DNS_PROXY_MARK)
                except OSError:
                    pass
                rem = effective_deadline - time.monotonic()
                if rem <= 0:
                    return b""
                sock.settimeout(rem)
                sock.connect((self.upstream_dns, self.upstream_port))
                rem = effective_deadline - time.monotonic()
                if rem <= 0:
                    return b""
                sock.settimeout(rem)
                sock.sendall(struct.pack("!H", len(query)) + query)
                len_buf = self._recv_exact(sock, 2, deadline=effective_deadline)
                if len(len_buf) < 2:
                    return b""
                resp_len = struct.unpack("!H", len_buf)[0]
                if resp_len < 12 or resp_len > 65535:
                    return b""
                response = self._recv_exact(sock, resp_len, deadline=effective_deadline)
                if len(response) != resp_len or not validate_response(query, response):
                    return b""
                return response
        except (OSError, TimeoutError):
            return b""

    @staticmethod
    def _recv_exact(
        sock: socket.socket,
        size: int,
        *,
        deadline: float | None = None,
    ) -> bytes:
        chunks: list[bytes] = []
        remaining = size
        while remaining > 0:
            if deadline is not None:
                time_left = deadline - time.monotonic()
                if time_left <= 0:
                    return b""
                sock.settimeout(time_left)
            chunk = sock.recv(remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    _LAN_RECON_SUFFIXES: tuple[str, ...] = (
        ".local",
        ".in-addr.arpa",
        ".ip6.arpa",
        ".home.arpa",
    )
    _LAN_RECON_EXACT: frozenset[str] = frozenset({
        "local",
        "in-addr.arpa",
        "ip6.arpa",
        "home.arpa",
    })

    @classmethod
    def _is_lan_recon_hostname(cls, hostname: str) -> bool:
        return hostname in cls._LAN_RECON_EXACT or any(
            hostname.endswith(sfx) for sfx in cls._LAN_RECON_SUFFIXES
        )

    def _should_block_locked(self, hostname: str) -> bool:
        """Evaluate hostname policy while ``self._state_lock`` is already held."""
        hostname = _normalize_domain_pattern(hostname)
        if not hostname:
            return True

        for pattern in self.deny_hosts:
            if matches_pattern(hostname, pattern):
                return True

        if self.mode == "whitelist":
            for pattern in self.hosts:
                if matches_pattern(hostname, pattern):
                    return False
            return True

        # Block unrestricted recursive DNS whenever IP whitelist or default-route
        # blacklist (0.0.0.0/0 and/or ::/0) is active without a hostname whitelist (#244, #357).
        if _should_suppress_upstream_dns(self.ip_mode, self.blocked_cidrs, self.mode):
            return True

        if self._is_lan_recon_hostname(hostname):
            return True

        if self.mode == "off":
            return False

        for pattern in self.hosts:
            if matches_pattern(hostname, pattern):
                return self.mode == "blacklist"

        return False

    def should_block(self, hostname: str) -> bool:
        """Check if hostname should be blocked.

        Security invariants:
        - Empty/malformed hostnames ALWAYS fail closed (blocked).
        - Explicit ``deny_hosts`` are evaluated BEFORE allowlist rules so blocking a
          subdomain overrides a whitelisted parent domain.
        - Local-network mDNS / reverse-DNS suffixes (``*.local``, ``*.in-addr.arpa``,
          ``*.ip6.arpa``, ``*.home.arpa``) are blocked unless explicitly whitelisted (#201).
        """
        with self._state_lock:
            return self._should_block_locked(hostname)

    def reload_rules(self, *_args: Any) -> bool:
        """Reload mode, hosts, deny_hosts, and blocked_cidrs atomically from ``rules_file``."""
        if not self.rules_file:
            return False
        try:
            with open(self.rules_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            new_mode = data.get("mode")
            new_hosts = data.get("hosts")
            new_deny = data.get("deny_hosts")
            new_blocked_cidrs = data.get("blocked_cidrs")
            new_allowed_cidrs = data.get("allowed_cidrs")
            new_ip_mode = data.get("ip_mode")
            generation = data.get("generation")
            if new_mode in ("off", "whitelist", "blacklist") and isinstance(new_hosts, list):
                with self._state_lock:
                    self.mode = new_mode
                    if new_ip_mode in ("off", "whitelist", "blacklist"):
                        self.ip_mode = new_ip_mode
                    self.hosts = [h for h in (_normalize_domain_pattern(x) for x in new_hosts) if h]
                    if isinstance(new_deny, list):
                        self.deny_hosts = [h for h in (_normalize_domain_pattern(x) for x in new_deny) if h]
                    if isinstance(new_blocked_cidrs, list):
                        self.blocked_cidrs = [str(c) for c in new_blocked_cidrs]
                        self._blocked_nets_v4, self._blocked_nets_v6 = _compile_blocked_networks(
                            self.blocked_cidrs
                        )
                    if isinstance(new_allowed_cidrs, list):
                        self.allowed_cidrs = [str(c) for c in new_allowed_cidrs]
                        self._allowed_nets_v4, self._allowed_nets_v6 = _compile_blocked_networks(
                            self.allowed_cidrs
                        )
                    if isinstance(generation, int) and not isinstance(generation, bool):
                        self._generation = max(self._generation + 1, generation)
                    else:
                        self._generation += 1
                # Synchronize BUI_DNS_DENY and flush BUI_DNS_ALLOW before writing ack so
                # failures withhold acknowledgement and retry via _ReloadCoordinator (#370).
                return self._reload_coordinator.flush_and_ack(generation)
        except (OSError, json.JSONDecodeError, ValueError):
            pass
        return False

    def _write_log_entry(self, entry: str) -> None:
        try:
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

    def _log_writer_loop(self) -> None:
        while True:
            entry = self._log_queue.get()
            try:
                self._write_log_entry(entry)
            finally:
                self._log_queue.task_done()

    def _ensure_log_writer(self) -> None:
        if self._log_writer_started:
            return
        with self._log_writer_start_lock:
            if not self._log_writer_started:
                self._log_writer_started = True
                threading.Thread(target=self._log_writer_loop, daemon=True).start()

    def log_query(
        self,
        hostname: str,
        blocked: bool,
        *,
        deadline: float | None = None,
        mode: str | None = None,
    ) -> None:
        """Append a structured DNS query event to ``log_file`` with bounded disk usage.

        When ``deadline`` is provided (TCP worker path), enqueues asynchronously
        so holding ``_log_lock`` or slow disk I/O can never stall TCP worker
        permits past the connection budget (#201).
        """
        if not self.log_file:
            return
        if mode is not None:
            current_mode = mode
        else:
            if not self._acquire_lock_with_deadline(self._state_lock, deadline):
                return
            try:
                current_mode = self.mode
            finally:
                self._state_lock.release()
        entry = json.dumps({
            "ts": round(time.time(), 3),
            "hostname": hostname,
            "action": "block" if blocked else "allow",
            "mode": current_mode,
        }) + "\n"
        if deadline is not None:
            self._ensure_log_writer()
            try:
                self._log_queue.put_nowait(entry)
            except queue.Full:
                pass
            return
        self._write_log_entry(entry)

    def _schedule_dns_deny_sync_async(self, *, request_retry: bool = False) -> None:
        """Run ``_sync_dns_deny_chain()`` and retry pending reload ack off deadline workers (#370, #418)."""
        if request_retry:
            self._reload_coordinator.request_flush_retry()
        with self._deny_sync_lock:
            self._deny_sync_needed = True
            if self._deny_sync_active:
                return
            self._deny_sync_active = True

        def _worker() -> None:
            try:
                while True:
                    with self._deny_sync_lock:
                        if not self._deny_sync_needed:
                            self._deny_sync_active = False
                            return
                        self._deny_sync_needed = False
                    if self._reload_coordinator.has_pending_work():
                        self._reload_coordinator.retry_pending_flush()
                    else:
                        with self._state_lock:
                            gen_before = self._generation
                        if not self._sync_dns_deny_chain():
                            with self._state_lock:
                                gen_unchanged = self._generation == gen_before
                            if gen_unchanged and not self._reload_coordinator.has_pending_work():
                                self._reload_coordinator.request_flush_retry()
            except Exception:
                with self._deny_sync_lock:
                    self._deny_sync_active = False

        threading.Thread(target=_worker, daemon=True).start()

    def _process_query(
        self,
        data: bytes,
        *,
        use_tcp: bool = False,
        deadline: float | None = None,
    ) -> bytes:
        """Validate, filter, forward (UDP or TCP), and update ``BUI_DNS_ALLOW``/``BUI_DNS_DENY`` for one DNS query."""
        if len(data) < 12:
            return b""
        qname, qtype, qclass, valid = parse_query_question(data)
        if not valid:
            self.log_query("<malformed>", True, deadline=deadline)
            return make_error_response(data, rcode=1)

        if not self._acquire_lock_with_deadline(self._state_lock, deadline):
            return b""
        qtype_rejected = False
        try:
            query_gen = self._generation
            current_mode = self.mode
            blocked = self._should_block_locked(qname)
            # In whitelist mode, restrict forwarded queries to QCLASS=IN and standard
            # address/service QTYPEs unless explicitly opted in (#368).
            if not blocked and current_mode == "whitelist":
                if qclass != QCLASS_IN or qtype not in self.allowed_qtypes:
                    qtype_rejected = True
        finally:
            self._state_lock.release()

        if qtype_rejected:
            self.log_query(qname, True, deadline=deadline, mode=current_mode)
            return make_error_response(data, rcode=5)

        self.log_query(qname, blocked, deadline=deadline, mode=current_mode)

        if blocked:
            return make_nxdomain(data)

        if use_tcp:
            response = (
                self.forward_tcp(data)
                if deadline is None
                else self.forward_tcp(data, deadline=deadline)
            )
        else:
            response = (
                self.forward(data)
                if deadline is None
                else self.forward(data, deadline=deadline)
            )
        if not response:
            return b""
        if not validate_response(data, response):
            return b""

        if not self._acquire_lock_with_deadline(self._state_lock, deadline):
            return b""
        try:
            current_mode = self.mode
            deny_patterns = list(self.deny_hosts)
            allow_patterns = list(self.hosts) if self.mode == "whitelist" else []
            if self.mode == "blacklist":
                deny_patterns.extend(self.hosts)
        finally:
            self._state_lock.release()
        ipv4s, ipv6s, hit_denied, v4_ttls, v6_ttls, authorized_names = _parse_response_answers_with_names(
            response,
            expected_qname=qname,
            deny_hosts=deny_patterns,
            allowed_hosts=allow_patterns,
        )
        if hit_denied:
            self.log_query(qname, True, deadline=deadline, mode=current_mode)
            return make_nxdomain(data)

        if ipv4s or ipv6s:
            # Record hostname -> IPs in bounded LRU so a subsequent live `block-host`
            # can immediately sever active flows via BUI_DNS_DENY (#370).
            if self._acquire_lock_with_deadline(self._state_lock, deadline):
                try:
                    self._record_resolution_locked(authorized_names or {qname}, ipv4s, ipv6s)
                finally:
                    self._state_lock.release()
            committed = self.allow_resolved_ips(
                ipv4s,
                ipv6s,
                v4_ttls=v4_ttls,
                v6_ttls=v6_ttls,
                expected_generation=query_gen,
                qname=qname,
                authorized_names=authorized_names,
                deadline=deadline,
            )
            if not committed:
                if deadline is not None:
                    if self._generation != query_gen:
                        self._schedule_dns_deny_sync_async(request_retry=True)
                    if time.monotonic() >= deadline:
                        return b""
                else:
                    if not self._sync_dns_deny_chain():
                        self._reload_coordinator.request_flush_retry()
                self.log_query(qname, True, deadline=deadline, mode=current_mode)
                return make_nxdomain(data)

        # Always re-check generation before returning ANY response (including empty answers
        # and non-whitelist modes) so a live rule reload invalidates in-flight queries (#368).
        if not self._acquire_lock_with_deadline(self._state_lock, deadline):
            return b""
        recheck_blocked = False
        recheck_mode = current_mode
        try:
            if self._generation != query_gen:
                recheck_mode = self.mode
                if self._should_block_locked(qname) or not self._cname_chain_allowed_locked(
                    qname, authorized_names
                ):
                    recheck_blocked = True
        finally:
            self._state_lock.release()
        if recheck_blocked:
            if ipv4s or ipv6s:
                if deadline is not None:
                    self._schedule_dns_deny_sync_async(request_retry=True)
                elif not self._sync_dns_deny_chain():
                    self._reload_coordinator.request_flush_retry()
            self.log_query(qname, True, deadline=deadline, mode=recheck_mode)
            return make_nxdomain(data)

        return response

    def handle_packet(self, sock: socket.socket, data: bytes, addr: tuple[Any, ...]) -> None:
        """Process one DNS UDP datagram concurrently with a bounded total deadline (#368)."""
        deadline = time.monotonic() + self.upstream_timeout
        try:
            response = self._process_query(data, use_tcp=False, deadline=deadline)
            if response:
                rem = deadline - time.monotonic()
                if rem > 0:
                    sock.sendto(response, addr)
        except (OSError, ValueError, struct.error):
            pass
        finally:
            self._inflight_sem.release()

    def handle_tcp_client(self, conn: socket.socket, *, total_timeout: float | None = None) -> None:
        """Process one DNS-over-TCP connection on ``127.0.0.1:53`` with a total deadline (#201)."""
        timeout = self.upstream_timeout if total_timeout is None else total_timeout
        deadline = time.monotonic() + timeout
        try:
            len_buf = self._recv_exact(conn, 2, deadline=deadline)
            if len(len_buf) < 2:
                return
            query_len = struct.unpack("!H", len_buf)[0]
            if query_len < 12 or query_len > 4096:
                return
            data = self._recv_exact(conn, query_len, deadline=deadline)
            if len(data) != query_len:
                return
            response = self._process_query(data, use_tcp=True, deadline=deadline)
            if response:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return
                conn.settimeout(rem)
                conn.sendall(struct.pack("!H", len(response)) + response)
        except (OSError, TimeoutError, ValueError, struct.error):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._tcp_inflight_sem.release()

    def stop(self) -> None:
        """Signal the proxy loop and workers to exit cleanly and close listener sockets."""
        self._stop_event.set()
        self._reload_event.set()
        for s in (self._udp_sock, self._tcp_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    def _tcp_accept_loop(self, tcp_sock: socket.socket, pool: ThreadPoolExecutor) -> None:
        """Accept incoming TCP/53 DNS connections on a pool isolated from UDP DNS (#201)."""
        tcp_sock.settimeout(0.25)
        while not self._stop_event.is_set():
            try:
                conn, _addr = tcp_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                continue
            if not self._tcp_inflight_sem.acquire(blocking=False):
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            try:
                pool.submit(self.handle_tcp_client, conn)
            except RuntimeError:
                try:
                    conn.close()
                except OSError:
                    pass
                self._tcp_inflight_sem.release()

    def _handle_sighup(self, *_args: Any) -> None:
        """Async-signal-safe SIGHUP handler that wakes the reload worker thread."""
        self._reload_event.set()

    def _reload_worker(self) -> None:
        """Apply queued rule reloads off the signal handler to prevent lock deadlocks."""
        while not self._stop_event.is_set():
            self._reload_event.wait()
            if self._stop_event.is_set():
                break
            self._reload_event.clear()
            self.reload_rules()

    def _write_ready_file_atomic(self) -> None:
        if not self.ready_file:
            return
        tmp_path = f"{self.ready_file}.tmp.{os.getpid()}.{threading.get_ident()}"
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, b"udp+tcp\n")
            finally:
                os.close(fd)
            os.replace(tmp_path, self.ready_file)
        except OSError:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    def serve_forever(
        self,
        *,
        bind_host: str | None = None,
        bind_port: int | None = None,
        ignore_sigint: bool = False,
        redirect_stderr_on_ready: bool = False,
    ) -> None:
        """Bind UDP and TCP ``bind_host:bind_port`` and serve DNS requests until stopped."""
        host = self.bind_host if bind_host is None else bind_host
        port = self.bind_port if bind_port is None else bind_port
        self._stop_event.clear()

        if threading.current_thread() is threading.main_thread():
            try:
                signal.signal(signal.SIGTERM, lambda *_args: self.stop())
            except (OSError, ValueError, AttributeError):
                pass
            try:
                signal.signal(
                    signal.SIGINT,
                    signal.SIG_IGN if ignore_sigint else (lambda *_args: self.stop()),
                )
            except (OSError, ValueError, AttributeError):
                pass

        if self.rules_file:
            self.reload_rules()
            threading.Thread(target=self._reload_worker, daemon=True).start()
            try:
                signal.signal(signal.SIGHUP, self._handle_sighup)
            except (OSError, ValueError, AttributeError):
                pass

        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
            try:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            except OSError:
                pass

        try:
            sock.bind((host, port))
        except PermissionError:
            sock.close()
            print(f"DNS proxy: Permission denied binding UDP port {port}", file=sys.stderr)
            sys.exit(1)
        except OSError as e:
            sock.close()
            print(f"DNS proxy: Failed to bind UDP: {e}", file=sys.stderr)
            sys.exit(1)

        actual_port = sock.getsockname()[1]
        tcp_sock = socket.socket(family, socket.SOCK_STREAM)
        tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
            try:
                tcp_sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            except OSError:
                pass
        try:
            tcp_sock.bind((host, actual_port))
            tcp_sock.listen(32)
        except OSError as e:
            try:
                tcp_sock.close()
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
            print(f"DNS proxy: Failed to bind TCP port {actual_port}: {e}", file=sys.stderr)
            sys.exit(1)

        self._udp_sock = sock
        self._tcp_sock = tcp_sock
        self.bound_port = actual_port

        threading.Thread(target=self._expiry_worker, daemon=True).start()

        udp_pool = ThreadPoolExecutor(max_workers=8)
        tcp_pool = ThreadPoolExecutor(max_workers=4)
        tcp_thread = threading.Thread(
            target=self._tcp_accept_loop,
            args=(tcp_sock, tcp_pool),
            daemon=True,
        )
        try:
            tcp_thread.start()
            # Detach stderr BEFORE publishing readiness so pasta_bootstrap.py never proceeds while
            # the proxy still holds a foreground PTY slave FD (#307, #343, #344).
            if redirect_stderr_on_ready:
                _redirect_fds_to_devnull((2,))
            # Signal readiness ONLY after BOTH UDP and TCP listeners are bound & listening (#207)
            self._write_ready_file_atomic()
            if self.ready_fd is not None:
                try:
                    os.write(self.ready_fd, b"ready\n")
                    os.close(self.ready_fd)
                except OSError:
                    pass
            sock.settimeout(0.25)
            while not self._stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(4096)
                except TimeoutError:
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    continue
                if not self._inflight_sem.acquire(blocking=False):
                    continue
                try:
                    udp_pool.submit(self.handle_packet, sock, data, addr)
                except RuntimeError:
                    self._inflight_sem.release()
        finally:
            self._stop_event.set()
            self._reload_event.set()
            try:
                tcp_sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            for s in (tcp_sock, sock):
                try:
                    s.close()
                except OSError:
                    pass
            tcp_thread.join(timeout=0.5)
            udp_pool.shutdown(wait=False, cancel_futures=True)
            tcp_pool.shutdown(wait=False, cancel_futures=True)
            self._udp_sock = None
            self._tcp_sock = None


def _redirect_fds_to_devnull(fds: tuple[int, ...]) -> None:
    """Redirect ``fds`` to ``/dev/null`` so background daemons never hold PTY slave FDs (#307)."""
    try:
        devnull = os.open(os.devnull, os.O_RDWR)
        try:
            for fd in fds:
                os.dup2(devnull, fd)
        finally:
            if devnull not in fds:
                os.close(devnull)
    except OSError:
        pass


def _detach_daemon_session() -> None:
    """Detach DNS proxy daemon into its own session and ignore ``SIGINT`` (#307)."""
    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    except (OSError, ValueError, AttributeError):
        pass
    try:
        os.setsid()
    except PermissionError:
        pass
    _redirect_fds_to_devnull((0, 1))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="bui filtering DNS proxy")
    parser.add_argument("--config", required=True, help="Path to JSON DNS proxy configuration file")
    parser.add_argument("--ready-file", default="", help="Path to write once UDP+TCP listeners are ready")
    parser.add_argument(
        "--daemon",
        action="store_true",
        help="Detach into a new session, redirect stdio to /dev/null, and ignore SIGINT (#307)",
    )
    args = parser.parse_args(argv)

    if args.daemon:
        _detach_daemon_session()

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    if args.ready_file:
        cfg["ready_file"] = args.ready_file
    proxy = DnsProxy.from_config_dict(cfg)
    proxy.serve_forever(
        ignore_sigint=args.daemon,
        redirect_stderr_on_ready=args.daemon,
    )


if __name__ == "__main__":
    main()
