"""Network traffic auditing via pcap capture.

This module provides traffic analysis for audit mode, parsing pcap files
captured by pasta to extract unique hosts and IPs contacted by the sandbox.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import stat
import struct
from collections import Counter
from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

DEFAULT_MAX_PCAP_BYTES = 100 * 1024 * 1024  # 100 MiB
DEFAULT_MAX_PACKETS = 250_000
DEFAULT_MAX_ENTRIES = 10_000
MAX_PCAP_PACKET_BYTES = 65535
MAX_PENDING_QNAMES_PER_KEY = 16


@dataclass
class AuditResult:
    """Results from analyzing a pcap capture."""

    # Unique public destination IPs with packet counts
    dest_ips: Counter[str] = field(default_factory=Counter)

    # Bytes sent to each public destination IP
    bytes_sent: Counter[str] = field(default_factory=Counter)

    # Bytes received from each public source IP
    bytes_recv: Counter[str] = field(default_factory=Counter)

    # Local/private/loopback/link-local/metadata destination IPs & byte counts
    local_dest_ips: Counter[str] = field(default_factory=Counter)
    local_bytes_sent: Counter[str] = field(default_factory=Counter)
    local_bytes_recv: Counter[str] = field(default_factory=Counter)

    # DNS queries seen (hostname -> resolved IPs)
    dns_queries: dict[str, list[str]] = field(default_factory=dict)

    # Reverse DNS cache (IP -> hostname if we saw the query)
    ip_to_hostname: dict[str, str] = field(default_factory=dict)

    # Bounds and anti-spoofing telemetry (#219)
    truncated: bool = False
    truncation_reason: str = ""
    packets_processed: int = 0
    untrusted_dns_responses_ignored: int = 0

    def total_connections(self) -> int:
        """Total number of outbound public packets."""
        return sum(self.dest_ips.values())

    def total_bytes_sent(self) -> int:
        """Total public bytes sent."""
        return sum(self.bytes_sent.values())

    def total_bytes_recv(self) -> int:
        """Total public bytes received."""
        return sum(self.bytes_recv.values())

    def total_local_connections(self) -> int:
        """Total number of outbound private/local/loopback/metadata packets."""
        return sum(self.local_dest_ips.values())

    def total_local_bytes_sent(self) -> int:
        """Total private/local bytes sent."""
        return sum(self.local_bytes_sent.values())

    def total_local_bytes_recv(self) -> int:
        """Total private/local bytes received."""
        return sum(self.local_bytes_recv.values())

    def unique_hosts(self) -> list[str]:
        """Get list of unique hosts (hostnames where known, IPs otherwise)."""
        hosts = []
        seen_ips = set()

        # Add hostnames for IPs we know
        for ip, hostname in self.ip_to_hostname.items():
            if ip in self.dest_ips:
                hosts.append(hostname)
                seen_ips.add(ip)

        # Add remaining IPs without known hostnames
        for ip in self.dest_ips:
            if ip not in seen_ips:
                hosts.append(ip)

        return sorted(hosts)


def _mark_truncated(result: AuditResult, reason: str) -> None:
    """Mark an AuditResult as truncated without overwriting the first reason."""
    result.truncated = True
    if not result.truncation_reason:
        result.truncation_reason = reason


def _record_ip_traffic(
    dest_ips: Counter[str],
    bytes_sent: Counter[str],
    ip: str,
    pkt_len: int,
    max_entries: int,
    result: AuditResult,
) -> None:
    """Record outbound IP packet/byte counters within ``max_entries``."""
    if ip in dest_ips or len(dest_ips) < max_entries:
        dest_ips[ip] += 1
        bytes_sent[ip] += pkt_len
    else:
        _mark_truncated(result, f"exceeded max unique IP limit ({max_entries:,})")


def _record_recv_bytes(
    bytes_recv: Counter[str],
    ip: str,
    pkt_len: int,
    max_entries: int,
    result: AuditResult,
) -> None:
    """Record inbound IP byte counters within ``max_entries``."""
    if ip in bytes_recv or len(bytes_recv) < max_entries:
        bytes_recv[ip] += pkt_len
    else:
        _mark_truncated(result, f"exceeded max unique IP limit ({max_entries:,})")


def _normalize_ip(ip: str) -> str | None:
    """Return canonical string form of an IP address, or None if invalid."""
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return None


def _normalize_trusted_dns_ips(
    trusted_dns_ips: Collection[str] | None,
) -> frozenset[str] | None:
    """Canonicalize an optional collection of trusted DNS resolver IP strings."""
    if trusted_dns_ips is None:
        return None
    normalized: set[str] = set()
    for raw in trusted_dns_ips:
        canon = _normalize_ip(raw.strip())
        if canon is not None:
            normalized.add(canon)
    return frozenset(normalized)


def parse_pcap(
    pcap_path: Path,
    *,
    trusted_dns_ips: Collection[str] | None = None,
    max_packets: int = DEFAULT_MAX_PACKETS,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_pcap_bytes: int = DEFAULT_MAX_PCAP_BYTES,
) -> AuditResult:
    """Parse a pcap file and extract network audit information.

    Uses dpkt for lightweight pcap parsing. Falls back to basic parsing
    if dpkt is not available.

    Args:
        pcap_path: Path to the pcap file
        trusted_dns_ips: Optional allowlist of resolver IPs whose DNS responses
            are trusted for hostname attribution. When provided, DNS responses
            from any other source IP are ignored.
        max_packets: Maximum number of packets to process before truncating.
        max_entries: Maximum unique entries per IP/DNS map before truncating.
        max_pcap_bytes: Maximum capture bytes to read before truncating.

    Returns:
        AuditResult with extracted information
    """
    try:
        return _parse_with_dpkt(
            pcap_path,
            trusted_dns_ips=trusted_dns_ips,
            max_packets=max_packets,
            max_entries=max_entries,
            max_pcap_bytes=max_pcap_bytes,
        )
    except ImportError:
        # dpkt not installed, try basic parsing
        return _parse_basic(
            pcap_path,
            max_packets=max_packets,
            max_entries=max_entries,
            max_pcap_bytes=max_pcap_bytes,
        )


def _open_regular_pcap(pcap_path: Path) -> BinaryIO:
    """Open ``pcap_path`` without following symlinks or blocking on FIFOs, verifying ``S_ISREG`` (#254)."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(str(pcap_path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing to parse non-regular PCAP path: {pcap_path}")
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb")


def _iter_pcap_frames(
    f: BinaryIO,
    *,
    max_packets: int,
    max_pcap_bytes: int,
    result: AuditResult,
) -> Iterator[bytes]:
    """Read libpcap packet frames enforcing per-packet ``caplen`` and total byte/packet caps before allocation (#254)."""
    try:
        if os.fstat(f.fileno()).st_size >= max_pcap_bytes:
            _mark_truncated(
                result,
                f"capture reached recording/read byte limit ({_format_bytes(max_pcap_bytes)}); partial capture",
            )
    except OSError:
        pass

    global_header = f.read(24)
    if len(global_header) < 24:
        return

    magic = struct.unpack("<I", global_header[:4])[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        endian = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        endian = ">"
    else:
        return

    bytes_seen = 24
    while True:
        if result.packets_processed >= max_packets:
            _mark_truncated(result, f"exceeded max packet limit ({max_packets:,})")
            break
        packet_header = f.read(16)
        if not packet_header:
            break
        if len(packet_header) < 16:
            _mark_truncated(result, "partial capture (truncated trailing packet record)")
            break

        _, _, incl_len, _ = struct.unpack(endian + "IIII", packet_header)
        if incl_len > MAX_PCAP_PACKET_BYTES:
            _mark_truncated(
                result,
                f"rejected oversized packet capture length ({incl_len:,} > {MAX_PCAP_PACKET_BYTES:,})",
            )
            break
        next_bytes = bytes_seen + 16 + incl_len
        if next_bytes > max_pcap_bytes:
            _mark_truncated(
                result,
                f"exceeded max capture read limit ({_format_bytes(max_pcap_bytes)})",
            )
            break
        buf = f.read(incl_len)
        if len(buf) < incl_len:
            _mark_truncated(result, "partial capture (truncated trailing packet record)")
            break
        bytes_seen = next_bytes
        result.packets_processed += 1
        yield buf


def _parse_with_dpkt(
    pcap_path: Path,
    *,
    trusted_dns_ips: Collection[str] | None = None,
    max_packets: int = DEFAULT_MAX_PACKETS,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_pcap_bytes: int = DEFAULT_MAX_PCAP_BYTES,
) -> AuditResult:
    """Parse pcap using dpkt library with bounded pre-allocation header validation."""
    import dpkt

    result = AuditResult()
    trusted_set = _normalize_trusted_dns_ips(trusted_dns_ips)
    pending_queries: dict[tuple[str, str, int, int], set[str]] = {}
    guest_mac: bytes | None = None

    def _maybe_learn_guest_mac(
        eth_obj: object,
        transport_obj: object,
        *,
        src_priv: bool,
        dst_priv: bool,
        is_ipv4: bool,
    ) -> None:
        nonlocal guest_mac
        if guest_mac is not None:
            return
        src_mac = getattr(eth_obj, "src", None)
        dst_mac = getattr(eth_obj, "dst", None)
        if not isinstance(src_mac, (bytes, bytearray)) or src_mac == dst_mac:
            return
        # Restrict the private->public heuristic to IPv4 TCP/UDP so pasta's fe80::/10
        # ICMPv6 link-local gateway messages can never poison guest_mac (#343).
        if is_ipv4 and src_priv and not dst_priv and isinstance(transport_obj, (dpkt.tcp.TCP, dpkt.udp.UDP)):
            guest_mac = bytes(src_mac)
            return
        if isinstance(transport_obj, dpkt.tcp.TCP):
            flags = getattr(transport_obj, "flags", 0)
            if (flags & dpkt.tcp.TH_SYN) and not (flags & dpkt.tcp.TH_ACK):
                guest_mac = bytes(src_mac)
                return
        if isinstance(transport_obj, (dpkt.udp.UDP, dpkt.tcp.TCP)) and getattr(transport_obj, "dport", 0) == 53:
            guest_mac = bytes(src_mac)

    with _open_regular_pcap(pcap_path) as f:
        for buf in _iter_pcap_frames(
            f,
            max_packets=max_packets,
            max_pcap_bytes=max_pcap_bytes,
            result=result,
        ):

            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except (dpkt.dpkt.Error, ValueError, struct.error, IndexError, OSError):
                continue

            # Handle IP packets
            if isinstance(eth.data, dpkt.ip.IP):
                ip = eth.data
                src_ip = socket.inet_ntoa(ip.src)
                dst_ip = socket.inet_ntoa(ip.dst)
                pkt_len = len(ip)
                src_priv = _is_private_ip(src_ip)
                dst_priv = _is_private_ip(dst_ip)
                _maybe_learn_guest_mac(eth, ip.data, src_priv=src_priv, dst_priv=dst_priv, is_ipv4=True)

                # Outbound destination (track both public and local/private/metadata)
                if dst_priv:
                    _record_ip_traffic(
                        result.local_dest_ips,
                        result.local_bytes_sent,
                        dst_ip,
                        pkt_len,
                        max_entries,
                        result,
                    )
                else:
                    _record_ip_traffic(
                        result.dest_ips,
                        result.bytes_sent,
                        dst_ip,
                        pkt_len,
                        max_entries,
                        result,
                    )

                # Inbound source
                if src_priv:
                    _record_recv_bytes(
                        result.local_bytes_recv, src_ip, pkt_len, max_entries, result
                    )
                else:
                    _record_recv_bytes(
                        result.bytes_recv, src_ip, pkt_len, max_entries, result
                    )

                # Check for UDP or TCP DNS queries/responses
                _extract_dns_from_transport(
                    ip.data,
                    dpkt,
                    result,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    trusted_dns_ips=trusted_set,
                    pending_queries=pending_queries,
                    max_entries=max_entries,
                )

            # Handle IPv6 packets
            elif isinstance(eth.data, dpkt.ip6.IP6):
                ip6 = eth.data
                src_ip = socket.inet_ntop(socket.AF_INET6, ip6.src)
                dst_ip = socket.inet_ntop(socket.AF_INET6, ip6.dst)
                pkt_len = len(ip6)
                src_priv = _is_private_ipv6(src_ip)
                dst_priv = _is_private_ipv6(dst_ip)
                _maybe_learn_guest_mac(eth, ip6.data, src_priv=src_priv, dst_priv=dst_priv, is_ipv4=False)

                # When both IPv6 endpoints are global unicast and guest_mac is known,
                # classify packet direction by Ethernet MAC so the sandbox's own global
                # IPv6 address is not misattributed as an external peer (#316).
                if not src_priv and not dst_priv and guest_mac is not None:
                    eth_src = bytes(getattr(eth, "src", b""))
                    eth_dst = bytes(getattr(eth, "dst", b""))
                    if eth_src == guest_mac:
                        _record_ip_traffic(
                            result.dest_ips,
                            result.bytes_sent,
                            dst_ip,
                            pkt_len,
                            max_entries,
                            result,
                        )
                    elif eth_dst == guest_mac:
                        _record_recv_bytes(
                            result.bytes_recv, src_ip, pkt_len, max_entries, result
                        )
                    else:
                        _record_ip_traffic(
                            result.dest_ips,
                            result.bytes_sent,
                            dst_ip,
                            pkt_len,
                            max_entries,
                            result,
                        )
                        _record_recv_bytes(
                            result.bytes_recv, src_ip, pkt_len, max_entries, result
                        )
                else:
                    # Outbound destination (track both public and local/private)
                    if dst_priv:
                        _record_ip_traffic(
                            result.local_dest_ips,
                            result.local_bytes_sent,
                            dst_ip,
                            pkt_len,
                            max_entries,
                            result,
                        )
                    else:
                        _record_ip_traffic(
                            result.dest_ips,
                            result.bytes_sent,
                            dst_ip,
                            pkt_len,
                            max_entries,
                            result,
                        )

                    # Inbound source
                    if src_priv:
                        _record_recv_bytes(
                            result.local_bytes_recv, src_ip, pkt_len, max_entries, result
                        )
                    else:
                        _record_recv_bytes(
                            result.bytes_recv, src_ip, pkt_len, max_entries, result
                        )

                # Check for IPv6 UDP or TCP DNS queries/responses
                _extract_dns_from_transport(
                    ip6.data,
                    dpkt,
                    result,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    trusted_dns_ips=trusted_set,
                    pending_queries=pending_queries,
                    max_entries=max_entries,
                )

    return result


def _unwrap_dns_payload(transport: object, dpkt_mod: object) -> bytes | None:
    """Return DNS wire payload from UDP or TCP transport, if present."""
    if isinstance(transport, dpkt_mod.udp.UDP):  # type: ignore[attr-defined]
        return transport.data
    if isinstance(transport, dpkt_mod.tcp.TCP):  # type: ignore[attr-defined]
        if len(transport.data) >= 2:
            msg_len = struct.unpack(">H", transport.data[:2])[0]
            if 0 < msg_len <= len(transport.data) - 2:
                return transport.data[2 : 2 + msg_len]
    return None


def _extract_dns_from_transport(
    transport: object,
    dpkt_mod: object,
    result: AuditResult,
    *,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    trusted_dns_ips: frozenset[str] | None = None,
    pending_queries: dict[tuple[str, str, int, int], set[str]] | None = None,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> None:
    """Inspect UDP/53 or TCP/53 packets for verified DNS hostname->IP mappings."""
    if not isinstance(transport, (dpkt_mod.udp.UDP, dpkt_mod.tcp.TCP)):  # type: ignore[attr-defined]
        return

    payload = _unwrap_dns_payload(transport, dpkt_mod)
    if not payload:
        return

    src_norm = _normalize_ip(src_ip) if src_ip is not None else None
    dst_norm = _normalize_ip(dst_ip) if dst_ip is not None else None

    # Track outbound queries so spoofed unsolicited responses cannot poison attribution.
    if transport.dport == 53 and pending_queries is not None and src_norm and dst_norm:
        try:
            dns_q = dpkt_mod.dns.DNS(payload)  # type: ignore[attr-defined]
            if dns_q.qr == dpkt_mod.dns.DNS_Q:  # type: ignore[attr-defined]
                key = (src_norm, dst_norm, int(transport.sport), int(dns_q.id))
                qnames = {
                    str(q.name).lower().rstrip(".")
                    for q in dns_q.qd
                    if getattr(q, "name", None)
                }
                if qnames:
                    if key in pending_queries:
                        existing_qnames = pending_queries[key]
                        for qn in qnames:
                            if len(existing_qnames) >= MAX_PENDING_QNAMES_PER_KEY:
                                break
                            existing_qnames.add(qn)
                    else:
                        if max_entries > 0:
                            while len(pending_queries) >= max_entries:
                                pending_queries.pop(next(iter(pending_queries)))
                            pending_queries[key] = set(list(qnames)[:MAX_PENDING_QNAMES_PER_KEY])
        except (dpkt_mod.dpkt.Error, OSError, ValueError, IndexError, KeyError, struct.error):  # type: ignore[attr-defined]
            pass

    if transport.sport != 53:
        return

    try:
        dns_r = dpkt_mod.dns.DNS(payload)  # type: ignore[attr-defined]
    except (dpkt_mod.dpkt.Error, OSError, ValueError, IndexError, KeyError, struct.error):  # type: ignore[attr-defined]
        return
    if dns_r.qr != dpkt_mod.dns.DNS_R:  # type: ignore[attr-defined]
        return

    # Reject responses from untrusted source IPs when resolver allowlist is known.
    if trusted_dns_ips is not None and (src_norm is None or src_norm not in trusted_dns_ips):
        result.untrusted_dns_responses_ignored += 1
        return

    expected_qnames: set[str] | None = None
    if pending_queries is not None and src_norm and dst_norm:
        key = (dst_norm, src_norm, int(transport.dport), int(dns_r.id))
        expected_qnames = pending_queries.get(key)
        resp_qnames = {
            str(q.name).lower().rstrip(".")
            for q in dns_r.qd
            if getattr(q, "name", None)
        }
        if not expected_qnames or not (resp_qnames & expected_qnames):
            result.untrusted_dns_responses_ignored += 1
            return

    _parse_dns_response(
        payload,
        result,
        max_entries=max_entries,
        expected_qnames=expected_qnames,
    )


def _parse_dns_response(
    data: bytes,
    result: AuditResult,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    expected_qnames: set[str] | None = None,
) -> None:
    """Parse DNS response to extract verified hostname -> IP mappings (#316).

    Enforces ``rcode == 0``, CNAME-chain ownership from the matched question name,
    and strict per-RR ``len(rdata)`` checks (4 bytes for A, 16 bytes for AAAA).
    """
    try:
        import dpkt
    except ImportError:
        return

    try:
        dns = dpkt.dns.DNS(data)

        if dns.qr != dpkt.dns.DNS_R:
            return
        if getattr(dns, "rcode", 0) != getattr(dpkt.dns, "DNS_RCODE_NOERR", 0):
            return

        for q in dns.qd:
            hostname = str(q.name)
            norm_hostname = hostname.lower().rstrip(".")
            if not norm_hostname:
                continue
            if expected_qnames is not None and norm_hostname not in expected_qnames:
                continue

            # Build CNAME chain strictly rooted at norm_hostname so unrelated RRs cannot poison attribution
            authorized_names: set[str] = {norm_hostname}
            changed = True
            while changed:
                changed = False
                for rr in dns.an:
                    if rr.type != dpkt.dns.DNS_CNAME:
                        continue
                    rr_owner = str(getattr(rr, "name", "") or "").lower().rstrip(".")
                    cname_target = str(getattr(rr, "cname", "") or "").lower().rstrip(".")
                    if rr_owner in authorized_names and cname_target and cname_target not in authorized_names:
                        authorized_names.add(cname_target)
                        changed = True

            ips: list[str] = []
            for rr in dns.an:
                rr_owner = str(getattr(rr, "name", "") or "").lower().rstrip(".")
                if rr_owner not in authorized_names:
                    continue
                rdata = getattr(rr, "rdata", b"") or b""
                if rr.type == dpkt.dns.DNS_A:
                    if len(rdata) != 4:
                        continue
                    ip = socket.inet_ntoa(rdata)
                elif rr.type == dpkt.dns.DNS_AAAA:
                    if len(rdata) != 16:
                        continue
                    ip = socket.inet_ntop(socket.AF_INET6, rdata)
                else:
                    continue
                ips.append(ip)
                if ip not in result.ip_to_hostname:
                    if len(result.ip_to_hostname) < max_entries:
                        result.ip_to_hostname[ip] = hostname
                    else:
                        _mark_truncated(
                            result,
                            f"exceeded max DNS mapping limit ({max_entries:,})",
                        )

            if ips:
                if hostname in result.dns_queries or len(result.dns_queries) < max_entries:
                    result.dns_queries[hostname] = ips
                else:
                    _mark_truncated(
                        result,
                        f"exceeded max DNS query limit ({max_entries:,})",
                    )

    except (dpkt.dpkt.Error, OSError, ValueError, IndexError, KeyError, struct.error):
        pass  # DNS parsing is best-effort on arbitrary captured packets


def _parse_basic(
    pcap_path: Path,
    *,
    max_packets: int = DEFAULT_MAX_PACKETS,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_pcap_bytes: int = DEFAULT_MAX_PCAP_BYTES,
) -> AuditResult:
    """Basic pcap parsing without dpkt (limited functionality)."""
    result = AuditResult()

    with _open_regular_pcap(pcap_path) as f:
        for packet_data in _iter_pcap_frames(
            f,
            max_packets=max_packets,
            max_pcap_bytes=max_pcap_bytes,
            result=result,
        ):

            # Basic Ethernet + IP parsing
            if len(packet_data) >= 34:  # Ethernet header (14) + IP header (20)
                ethertype = struct.unpack(">H", packet_data[12:14])[0]

                if ethertype == 0x0800:  # IPv4
                    ip_header = packet_data[14:34]
                    dst_ip = socket.inet_ntoa(ip_header[16:20])
                    pkt_len = len(packet_data) - 14

                    if _is_private_ip(dst_ip):
                        _record_ip_traffic(
                            result.local_dest_ips,
                            result.local_bytes_sent,
                            dst_ip,
                            pkt_len,
                            max_entries,
                            result,
                        )
                    else:
                        _record_ip_traffic(
                            result.dest_ips,
                            result.bytes_sent,
                            dst_ip,
                            pkt_len,
                            max_entries,
                            result,
                        )
                elif ethertype == 0x86DD and len(packet_data) >= 54:  # IPv6 (14 + 40)
                    dst_ip = socket.inet_ntop(socket.AF_INET6, packet_data[38:54])
                    pkt_len = len(packet_data) - 14
                    if _is_private_ipv6(dst_ip):
                        _record_ip_traffic(
                            result.local_dest_ips,
                            result.local_bytes_sent,
                            dst_ip,
                            pkt_len,
                            max_entries,
                            result,
                        )
                    else:
                        _record_ip_traffic(
                            result.dest_ips,
                            result.bytes_sent,
                            dst_ip,
                            pkt_len,
                            max_entries,
                            result,
                        )

    return result


def _is_non_public_ipv4(addr: ipaddress.IPv4Address) -> bool:
    """Return True for private, loopback, link-local, CGNAT, multicast, reserved, or unspecified IPv4."""
    return (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _is_private_ip(ip: str) -> bool:
    """Check if an IPv4 address is non-public (private/local/CGNAT/reserved/multicast)."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False  # Malformed IP
    return _is_non_public_ipv4(addr)


def _is_private_ipv6(ip: str) -> bool:
    """Check if an IPv6 address is non-public (including IPv4-mapped, fe80::/10, fec0::/10)."""
    try:
        addr = ipaddress.IPv6Address(ip)
    except ValueError:
        return False  # Malformed IP
    if addr.ipv4_mapped is not None:
        return _is_non_public_ipv4(addr.ipv4_mapped)
    return (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_site_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _format_bytes(num_bytes: int) -> str:
    """Format bytes as human-readable string."""
    from bui.core.primitives.formatting import format_bytes

    return format_bytes(num_bytes, iec=False)


def _reverse_dns_lookup(ip: str, timeout: float = 1.5) -> str | None:
    """Attempt reverse DNS lookup for an IP address without hanging interpreter exit (#316, #343).

    Uses a single daemon thread rather than ``ThreadPoolExecutor`` so a stalled
    ``gethostbyaddr()`` cannot block Python's ``concurrent.futures`` atexit join.
    """
    import threading

    result_box: list[str | None] = [None]

    def _worker() -> None:
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            result_box[0] = hostname
        except (socket.herror, socket.gaierror, OSError):
            pass

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    thread.join(timeout=timeout)
    return result_box[0]


def _resolve_unknown_ips(result: AuditResult) -> None:
    """Attempt to resolve hostnames for IPs without DNS mappings."""
    for ip in result.dest_ips:
        if ip not in result.ip_to_hostname:
            # Skip multicast addresses
            if ip.startswith("ff"):
                continue
            hostname = _reverse_dns_lookup(ip)
            if hostname:
                result.ip_to_hostname[ip] = hostname


def _print_ip_table(
    dest_ips: Counter[str],
    bytes_sent: Counter[str],
    bytes_recv: Counter[str],
    ip_to_hostname: dict[str, str],
) -> None:
    """Print a sorted per-IP traffic summary table."""
    all_ips = set(dest_ips.keys()) | set(bytes_recv.keys())
    ip_data = []

    for ip in all_ips:
        packets = dest_ips.get(ip, 0)
        sent = bytes_sent.get(ip, 0)
        recv = bytes_recv.get(ip, 0)
        hostname = ip_to_hostname.get(ip)
        ip_data.append((ip, sent, recv, packets, hostname))

    ip_data.sort(key=lambda x: (x[1] + x[2], x[3]), reverse=True)

    print()
    print(f"  {'IP':<40}  {'Sent':>10}  {'Recv':>10}  {'Pkts':>6}  Hostname")
    print("  " + "-" * 90)

    from bui.core.fileutils import sanitize_terminal_text

    for ip, sent, recv, packets, hostname in ip_data[:20]:
        sent_str = _format_bytes(sent)
        recv_str = _format_bytes(recv)
        host_str = sanitize_terminal_text(hostname) if hostname else ""
        print(f"  {ip:<40}  {sent_str:>10}  {recv_str:>10}  {packets:>6}  {host_str}")

    if len(ip_data) > 20:
        print(f"\n  ... and {len(ip_data) - 20} more")


def print_audit_summary(
    result: AuditResult,
    pcap_path: Path | None = None,
    *,
    resolve_reverse_dns: bool = False,
) -> None:
    """Print a human-readable summary of audit results.

    Host-side reverse DNS lookup is disabled by default so auditing untrusted
    captures does not emit unsolicited host PTR queries.
    """
    print("\n" + "=" * 60)
    print("NETWORK AUDIT RESULTS")
    print("=" * 60)

    if pcap_path and pcap_path.exists():
        print(f"\nCapture file: {pcap_path}")
        print("  (open in Wireshark for detailed analysis)")

    if result.truncated:
        reason = result.truncation_reason or "configured limit reached"
        print(
            f"\nWARNING: Audit analysis truncated ({reason}); summary is incomplete."
        )

    if result.untrusted_dns_responses_ignored > 0:
        print(
            f"\nNote: Ignored {result.untrusted_dns_responses_ignored} untrusted/unmatched "
            "DNS response packet(s) to prevent hostname attribution spoofing."
        )

    has_public = bool(result.dest_ips or result.bytes_recv)
    has_local = bool(result.local_dest_ips or result.local_bytes_recv)

    if not has_public and not has_local:
        print("\nNo outbound connections detected.")
        print("=" * 60)
        return

    if has_public:
        if resolve_reverse_dns:
            print("\nResolving hostnames...", end=" ", flush=True)
            _resolve_unknown_ips(result)
            print("done.")

        print(f"\nTotal public packets: {result.total_connections()}")
        print(f"Unique public destinations: {len(result.dest_ips)}")
        print(f"Data sent: {_format_bytes(result.total_bytes_sent())}")
        print(f"Data received: {_format_bytes(result.total_bytes_recv())}")
        print("\nPublic traffic by destination:")
        _print_ip_table(
            result.dest_ips,
            result.bytes_sent,
            result.bytes_recv,
            result.ip_to_hostname,
        )
    else:
        print("\nNo public outbound connections detected.")

    if has_local:
        print("\nLOCAL / PRIVATE NETWORK TRAFFIC (loopback / LAN / link-local / metadata):")
        print(f"  Local packets: {result.total_local_connections()}")
        print(f"  Unique local destinations: {len(result.local_dest_ips)}")
        print(f"  Local data sent: {_format_bytes(result.total_local_bytes_sent())}")
        print(f"  Local data received: {_format_bytes(result.total_local_bytes_recv())}")
        _print_ip_table(
            result.local_dest_ips,
            result.local_bytes_sent,
            result.local_bytes_recv,
            result.ip_to_hostname,
        )

    print("=" * 60)
