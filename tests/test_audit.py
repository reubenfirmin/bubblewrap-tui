"""Tests for net/audit.py - Network traffic auditing via pcap parsing."""

from __future__ import annotations

import socket
import struct
import tempfile
from collections import Counter
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from bui.core.net.audit import (
    AuditResult,
    _format_bytes,
    _is_private_ip,
    _is_private_ipv6,
    _parse_basic,
    parse_pcap,
)
import os
import stat
import subprocess
from types import SimpleNamespace
from bui.core.model import SandboxConfig
from bui.core.model.network_filter import AuditConfig, NetworkFilter, NetworkMode
from bui.core.net import audit as audit_mod
from bui.core.net import pasta_exec
import shutil
import sys
import threading
import time
from bui.core.compartments import create_compartment, load_compartment
from bui.core.net.audit import _is_private_ip, _is_private_ipv6, _parse_basic, parse_pcap, print_audit_summary
from helpers.dns import build_dns_query, build_dns_response as _build_dns_response
from helpers.procfs import can_run_live_bwrap as _can_run_real_bwrap


class TestAuditResult:
    """Tests for AuditResult dataclass."""

    def test_empty_result(self):
        """Default values are empty counters/dicts."""
        result = AuditResult()
        assert result.dest_ips == Counter()
        assert result.bytes_sent == Counter()
        assert result.bytes_recv == Counter()
        assert result.dns_queries == {}
        assert result.ip_to_hostname == {}

    def test_total_connections(self):
        """total_connections sums dest_ips counter values."""
        result = AuditResult()
        result.dest_ips["1.1.1.1"] = 5
        result.dest_ips["8.8.8.8"] = 3
        assert result.total_connections() == 8

    def test_total_connections_empty(self):
        """total_connections returns 0 for empty result."""
        result = AuditResult()
        assert result.total_connections() == 0

    def test_total_bytes_sent(self):
        """total_bytes_sent sums bytes_sent counter values."""
        result = AuditResult()
        result.bytes_sent["1.1.1.1"] = 1000
        result.bytes_sent["8.8.8.8"] = 500
        assert result.total_bytes_sent() == 1500

    def test_total_bytes_sent_empty(self):
        """total_bytes_sent returns 0 for empty result."""
        result = AuditResult()
        assert result.total_bytes_sent() == 0

    def test_total_bytes_recv(self):
        """total_bytes_recv sums bytes_recv counter values."""
        result = AuditResult()
        result.bytes_recv["1.1.1.1"] = 2000
        result.bytes_recv["8.8.8.8"] = 3000
        assert result.total_bytes_recv() == 5000

    def test_total_bytes_recv_empty(self):
        """total_bytes_recv returns 0 for empty result."""
        result = AuditResult()
        assert result.total_bytes_recv() == 0

    def test_unique_hosts_returns_sorted(self):
        """unique_hosts returns sorted list."""
        result = AuditResult()
        result.dest_ips["8.8.8.8"] = 1
        result.dest_ips["1.1.1.1"] = 1
        result.dest_ips["4.4.4.4"] = 1
        hosts = result.unique_hosts()
        assert hosts == ["1.1.1.1", "4.4.4.4", "8.8.8.8"]

    def test_unique_hosts_prefers_hostname(self):
        """unique_hosts returns hostname when ip_to_hostname mapping exists."""
        result = AuditResult()
        result.dest_ips["8.8.8.8"] = 1
        result.ip_to_hostname["8.8.8.8"] = "dns.google"
        hosts = result.unique_hosts()
        assert "dns.google" in hosts
        assert "8.8.8.8" not in hosts

    def test_unique_hosts_falls_back_to_ip(self):
        """unique_hosts returns IP when no hostname mapping."""
        result = AuditResult()
        result.dest_ips["1.1.1.1"] = 1
        # No ip_to_hostname entry for 1.1.1.1
        hosts = result.unique_hosts()
        assert "1.1.1.1" in hosts

    def test_unique_hosts_mixed(self):
        """unique_hosts correctly handles mix of hostnames and IPs."""
        result = AuditResult()
        result.dest_ips["8.8.8.8"] = 1
        result.dest_ips["1.1.1.1"] = 1
        result.ip_to_hostname["8.8.8.8"] = "dns.google"
        hosts = result.unique_hosts()
        assert "dns.google" in hosts
        assert "1.1.1.1" in hosts
        assert "8.8.8.8" not in hosts


class TestIsPrivateIP:
    """Tests for _is_private_ip function."""

    def test_10_x_x_x_is_private(self):
        """10.0.0.0/8 is private."""
        assert _is_private_ip("10.0.0.1") is True
        assert _is_private_ip("10.255.255.255") is True
        assert _is_private_ip("10.50.100.200") is True

    def test_172_16_to_31_is_private(self):
        """172.16.0.0/12 is private."""
        assert _is_private_ip("172.16.0.1") is True
        assert _is_private_ip("172.31.255.255") is True
        assert _is_private_ip("172.20.10.5") is True
        # 172.15 and 172.32 are NOT private
        assert _is_private_ip("172.15.0.1") is False
        assert _is_private_ip("172.32.0.1") is False

    def test_192_168_x_x_is_private(self):
        """192.168.0.0/16 is private."""
        assert _is_private_ip("192.168.0.1") is True
        assert _is_private_ip("192.168.255.255") is True
        assert _is_private_ip("192.168.1.100") is True

    def test_127_x_x_x_is_private(self):
        """Loopback 127.0.0.0/8 is private."""
        assert _is_private_ip("127.0.0.1") is True
        assert _is_private_ip("127.255.255.255") is True

    def test_169_254_x_x_is_private(self):
        """Link-local 169.254.0.0/16 is private."""
        assert _is_private_ip("169.254.0.1") is True
        assert _is_private_ip("169.254.255.255") is True

    def test_8_8_8_8_is_public(self):
        """Google DNS 8.8.8.8 is public."""
        assert _is_private_ip("8.8.8.8") is False

    def test_1_1_1_1_is_public(self):
        """Cloudflare DNS 1.1.1.1 is public."""
        assert _is_private_ip("1.1.1.1") is False

    def test_other_public_ips(self):
        """Other public IPs are correctly identified."""
        assert _is_private_ip("93.184.216.34") is False  # example.com
        assert _is_private_ip("140.82.121.3") is False  # github.com
        assert _is_private_ip("208.67.222.222") is False  # OpenDNS

    def test_malformed_ip_non_numeric(self):
        """Malformed IPs with non-numeric parts return False."""
        assert _is_private_ip("abc.def.ghi.jkl") is False
        assert _is_private_ip("10.0.0.x") is False
        assert _is_private_ip("192.168.1.abc") is False

    def test_malformed_ip_wrong_parts(self):
        """Malformed IPs with wrong number of parts return False."""
        assert _is_private_ip("10.0.0") is False
        assert _is_private_ip("10.0.0.1.5") is False
        assert _is_private_ip("10") is False
        assert _is_private_ip("") is False

    def test_malformed_ip_empty_parts(self):
        """Malformed IPs with empty parts return False."""
        assert _is_private_ip("10..0.1") is False
        assert _is_private_ip(".10.0.0.1") is False
        assert _is_private_ip("10.0.0.1.") is False


class TestIsPrivateIPv6:
    """Tests for _is_private_ipv6 function."""

    def test_fe80_link_local_is_private(self):
        """fe80::/10 link-local is private."""
        assert _is_private_ipv6("fe80::1") is True
        assert _is_private_ipv6("fe80::abcd:ef01:2345:6789") is True
        assert _is_private_ipv6("FE80::1") is True  # Case insensitive

    def test_fc_unique_local_is_private(self):
        """fc00::/7 unique local addresses are private."""
        assert _is_private_ipv6("fc00::1") is True
        assert _is_private_ipv6("fcab:cdef:1234:5678::1") is True

    def test_fd_unique_local_is_private(self):
        """fd00::/8 unique local addresses are private."""
        assert _is_private_ipv6("fd00::1") is True
        assert _is_private_ipv6("fdab:cdef:1234:5678::1") is True

    def test_loopback_is_private(self):
        """::1 loopback is private."""
        assert _is_private_ipv6("::1") is True

    def test_multicast_is_private(self):
        """ff00::/8 multicast is private."""
        assert _is_private_ipv6("ff00::1") is True
        assert _is_private_ipv6("ff02::1") is True
        assert _is_private_ipv6("FF02::1") is True  # Case insensitive

    def test_global_unicast_is_public(self):
        """Global unicast addresses are public; documentation prefix is non-public."""
        assert _is_private_ipv6("2001:db8::1") is True  # RFC 3849 documentation prefix
        assert _is_private_ipv6("2606:4700:4700::1111") is False  # Cloudflare DNS
        assert _is_private_ipv6("2606:2800:220:1:248:1893:25c8:1946") is False
        assert _is_private_ipv6("2607:f8b0:4004:800::200e") is False  # google.com


class TestFormatBytes:
    """Tests for _format_bytes function."""

    def test_bytes(self):
        """Under 1KB shows 'X B'."""
        assert _format_bytes(0) == "0 B"
        assert _format_bytes(1) == "1 B"
        assert _format_bytes(512) == "512 B"
        assert _format_bytes(1023) == "1023 B"

    def test_kilobytes(self):
        """1KB-1MB shows 'X.X KB'."""
        assert _format_bytes(1024) == "1.0 KB"
        assert _format_bytes(1536) == "1.5 KB"
        assert _format_bytes(10240) == "10.0 KB"
        assert _format_bytes(1024 * 1024 - 1) == "1024.0 KB"

    def test_megabytes(self):
        """1MB-1GB shows 'X.X MB'."""
        assert _format_bytes(1024 * 1024) == "1.0 MB"
        assert _format_bytes(1024 * 1024 * 10) == "10.0 MB"
        assert _format_bytes(1024 * 1024 * 500) == "500.0 MB"

    def test_gigabytes(self):
        """Over 1GB shows 'X.X GB'."""
        assert _format_bytes(1024 * 1024 * 1024) == "1.0 GB"
        assert _format_bytes(1024 * 1024 * 1024 * 2) == "2.0 GB"


class TestParsePcap:
    """Tests for parse_pcap function."""

    def test_empty_file(self, tmp_path):
        """Returns empty AuditResult for empty file."""
        pcap_file = tmp_path / "empty.pcap"
        pcap_file.write_bytes(b"")
        result = parse_pcap(pcap_file)
        assert result.total_connections() == 0

    def test_nonexistent_file(self, tmp_path):
        """Raises error for nonexistent file."""
        pcap_file = tmp_path / "nonexistent.pcap"
        with pytest.raises(FileNotFoundError):
            parse_pcap(pcap_file)

    def test_fallback_without_dpkt(self, tmp_path):
        """Falls back to basic parsing when dpkt unavailable."""
        # Create minimal valid pcap with one IPv4 packet to public IP
        pcap_file = tmp_path / "test.pcap"
        pcap_data = _create_minimal_pcap_with_ipv4_packet("8.8.8.8")
        pcap_file.write_bytes(pcap_data)

        # Mock dpkt import to fail
        with patch.dict("sys.modules", {"dpkt": None}):
            with patch("bui.core.net.audit._parse_with_dpkt", side_effect=ImportError):
                result = parse_pcap(pcap_file)
                # Should have parsed the packet via _parse_basic
                assert "8.8.8.8" in result.dest_ips


class TestParseBasic:
    """Tests for _parse_basic function (basic pcap parsing without dpkt)."""

    def test_invalid_magic(self, tmp_path):
        """Returns empty result for non-pcap file."""
        pcap_file = tmp_path / "invalid.pcap"
        pcap_file.write_bytes(b"not a pcap file at all")
        result = _parse_basic(pcap_file)
        assert result.total_connections() == 0

    def test_little_endian_pcap(self, tmp_path):
        """Parses little-endian pcap correctly."""
        pcap_file = tmp_path / "le.pcap"
        pcap_data = _create_minimal_pcap_with_ipv4_packet("1.1.1.1", big_endian=False)
        pcap_file.write_bytes(pcap_data)
        result = _parse_basic(pcap_file)
        assert "1.1.1.1" in result.dest_ips

    def test_big_endian_pcap(self, tmp_path):
        """Parses big-endian pcap correctly."""
        pcap_file = tmp_path / "be.pcap"
        pcap_data = _create_minimal_pcap_with_ipv4_packet("1.1.1.1", big_endian=True)
        pcap_file.write_bytes(pcap_data)
        result = _parse_basic(pcap_file)
        assert "1.1.1.1" in result.dest_ips

    def test_ipv4_packet_extraction(self, tmp_path):
        """Extracts IPv4 destination IPs correctly."""
        pcap_file = tmp_path / "ipv4.pcap"
        pcap_data = _create_minimal_pcap_with_ipv4_packet("93.184.216.34")
        pcap_file.write_bytes(pcap_data)
        result = _parse_basic(pcap_file)
        assert "93.184.216.34" in result.dest_ips

    def test_filters_private_ips(self, tmp_path):
        """Doesn't count private IPs in public dest_ips, but tracks them in local_dest_ips (#171)."""
        pcap_file = tmp_path / "private.pcap"
        pcap_data = _create_minimal_pcap_with_ipv4_packet("192.168.1.1")
        pcap_file.write_bytes(pcap_data)
        result = _parse_basic(pcap_file)
        assert "192.168.1.1" not in result.dest_ips
        assert result.total_connections() == 0
        assert result.local_dest_ips["192.168.1.1"] == 1
        assert result.total_local_connections() == 1

    def test_print_audit_summary_shows_local_traffic_and_skips_reverse_dns_by_default(self, capsys):
        """Regression (#171): local/metadata traffic is reported prominently; reverse DNS is opt-in."""
        from bui.core.net.audit import print_audit_summary

        result = AuditResult()
        result.local_dest_ips["169.254.169.254"] = 3
        result.local_bytes_sent["169.254.169.254"] = 512

        with patch("bui.core.net.audit._reverse_dns_lookup") as mock_rdns:
            print_audit_summary(result)
            mock_rdns.assert_not_called()

        out = capsys.readouterr().out
        assert "LOCAL / PRIVATE NETWORK TRAFFIC" in out
        assert "169.254.169.254" in out

    def test_truncated_packet_header(self, tmp_path):
        """Handles truncated packet header gracefully."""
        pcap_file = tmp_path / "truncated.pcap"
        # Global header only, no packets
        global_header = _create_pcap_global_header(big_endian=False)
        pcap_file.write_bytes(global_header)
        result = _parse_basic(pcap_file)
        assert result.total_connections() == 0

    def test_truncated_packet_data(self, tmp_path):
        """Handles truncated packet data gracefully."""
        pcap_file = tmp_path / "truncated_data.pcap"
        global_header = _create_pcap_global_header(big_endian=False)
        # Packet header claiming 100 bytes but only providing 10
        packet_header = struct.pack("<IIII", 0, 0, 100, 100)
        packet_data = b"\x00" * 10
        pcap_file.write_bytes(global_header + packet_header + packet_data)
        result = _parse_basic(pcap_file)
        assert result.total_connections() == 0

    def test_oversized_packet_rejected(self, tmp_path):
        """Packets claiming huge sizes are rejected to prevent memory exhaustion."""
        pcap_file = tmp_path / "oversized.pcap"
        global_header = _create_pcap_global_header(big_endian=False)
        # Malicious packet header claiming 4GB (0xFFFFFFFF bytes)
        # This would cause memory exhaustion if not handled
        packet_header = struct.pack("<IIII", 0, 0, 0xFFFFFFFF, 0xFFFFFFFF)
        pcap_file.write_bytes(global_header + packet_header)
        # Should not crash or hang - should return early
        result = _parse_basic(pcap_file)
        assert result.total_connections() == 0

    def test_multiple_packets(self, tmp_path):
        """Correctly counts multiple packets to same destination."""
        pcap_file = tmp_path / "multi.pcap"
        pcap_data = _create_pcap_with_multiple_packets(
            [("8.8.8.8", 3), ("1.1.1.1", 2)]
        )
        pcap_file.write_bytes(pcap_data)
        result = _parse_basic(pcap_file)
        assert result.dest_ips["8.8.8.8"] == 3
        assert result.dest_ips["1.1.1.1"] == 2


class TestParseDnsResponse:
    """Tests for DNS parsing (requires dpkt)."""

    @pytest.fixture
    def mock_dpkt(self):
        """Mock dpkt module."""
        dpkt_mock = MagicMock()

        # Mock DNS constants
        dpkt_mock.dns.DNS_R = 1
        dpkt_mock.dns.DNS_A = 1
        dpkt_mock.dns.DNS_AAAA = 28

        return dpkt_mock

    def test_dns_response_extracts_hostname_mapping(self, mock_dpkt):
        """DNS response correctly maps hostname to IP."""
        result = AuditResult()

        # Build a real RFC 1035 DNS A response packet (tested without dpkt.dns.DNS, #385)
        qname_wire = b"\x07example\x03com\x00"
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        question = qname_wire + struct.pack("!HH", 1, 1)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("93.184.216.34")
        dns_packet = header + question + answer

        from bui.core.net.audit import _parse_dns_response

        _parse_dns_response(dns_packet, result)

        assert result.ip_to_hostname.get("93.184.216.34") == "example.com"
        assert "example.com" in result.dns_queries


# Helper functions for creating test pcap data


def _create_pcap_global_header(big_endian: bool = False) -> bytes:
    """Create a pcap global header.

    The pcap magic number is always 0xa1b2c3d4, but written in the file's
    native endianness. When read as little-endian, LE files give 0xa1b2c3d4
    and BE files give 0xd4c3b2a1.
    """
    endian = ">" if big_endian else "<"
    magic = 0xa1b2c3d4  # Standard pcap magic, written in file's endianness
    return struct.pack(
        endian + "IHHiIII",
        magic,  # Magic number
        2,  # Major version
        4,  # Minor version
        0,  # Timezone offset
        0,  # Timestamp accuracy
        65535,  # Snapshot length
        1,  # Link-layer type (Ethernet)
    )


def _create_ethernet_ipv4_packet(dst_ip: str, src_ip: str = "192.168.1.100") -> bytes:
    """Create a minimal Ethernet + IPv4 packet."""
    # Ethernet header (14 bytes)
    eth_header = (
        b"\x00\x00\x00\x00\x00\x01"  # Destination MAC
        + b"\x00\x00\x00\x00\x00\x02"  # Source MAC
        + b"\x08\x00"  # EtherType (IPv4)
    )

    # IPv4 header (20 bytes minimum)
    src_bytes = socket.inet_aton(src_ip)
    dst_bytes = socket.inet_aton(dst_ip)
    ip_header = (
        b"\x45"  # Version (4) + IHL (5)
        + b"\x00"  # DSCP + ECN
        + b"\x00\x28"  # Total length (40 bytes)
        + b"\x00\x00"  # Identification
        + b"\x40\x00"  # Flags + Fragment offset (Don't Fragment)
        + b"\x40"  # TTL (64)
        + b"\x06"  # Protocol (TCP)
        + b"\x00\x00"  # Header checksum (ignored)
        + src_bytes  # Source IP
        + dst_bytes  # Destination IP
    )

    return eth_header + ip_header


def _create_minimal_pcap_with_ipv4_packet(
    dst_ip: str, big_endian: bool = False
) -> bytes:
    """Create a minimal pcap file with one IPv4 packet."""
    global_header = _create_pcap_global_header(big_endian)
    packet = _create_ethernet_ipv4_packet(dst_ip)

    endian = ">" if big_endian else "<"
    packet_header = struct.pack(
        endian + "IIII",
        0,  # Timestamp seconds
        0,  # Timestamp microseconds
        len(packet),  # Captured length
        len(packet),  # Original length
    )

    return global_header + packet_header + packet


def _create_pcap_with_multiple_packets(
    dst_ips_and_counts: list[tuple[str, int]], big_endian: bool = False
) -> bytes:
    """Create a pcap file with multiple packets to various destinations."""
    data = _create_pcap_global_header(big_endian)
    endian = ">" if big_endian else "<"

    for dst_ip, count in dst_ips_and_counts:
        for _ in range(count):
            packet = _create_ethernet_ipv4_packet(dst_ip)
            packet_header = struct.pack(
                endian + "IIII",
                0,  # Timestamp seconds
                0,  # Timestamp microseconds
                len(packet),  # Captured length
                len(packet),  # Original length
            )
            data += packet_header + packet

    return data


# ---------------------------------------------------------------------------
# Audit PCAP hardening and pre-recording mode enforcement (#254)
# ---------------------------------------------------------------------------


def _pcap_global_header(*, big_endian: bool = False) -> bytes:
    magic = 0xD4C3B2A1 if big_endian else 0xA1B2C3D4
    endian = ">" if big_endian else "<"
    return struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1)


def _pcap_packet(payload: bytes, *, incl_len: int | None = None) -> bytes:
    length = len(payload) if incl_len is None else incl_len
    return struct.pack("<IIII", 1700000000, 0, length, length) + payload


class TestAuditPcapHardening:
    """#254: Reject oversized caplen, bound pending_queries per key, and block symlink/FIFO PCAP opens."""

    def test_parse_pcap_dpkt_rejects_oversized_caplen_before_allocation(self, tmp_path):
        pcap_file = tmp_path / "malicious.pcap"
        pcap_file.write_bytes(
            _pcap_global_header() + struct.pack("<IIII", 1700000000, 0, 0xFFFFFFFF, 0xFFFFFFFF)
        )
        res = audit_mod.parse_pcap(pcap_file)
        assert res.truncated is True
        assert "oversized" in res.truncation_reason.lower()
        assert res.packets_processed == 0

        res_basic = audit_mod._parse_basic(pcap_file)
        assert res_basic.truncated is True
        assert "oversized" in res_basic.truncation_reason.lower()

    def test_pending_queries_per_key_is_bounded(self):
        dpkt = pytest.importorskip("dpkt")
        result = audit_mod.AuditResult()
        pending: dict[tuple[str, str, int, int], set[str]] = {}
        for i in range(50):
            dns_q = dpkt.dns.DNS(
                id=0x1337,
                qr=dpkt.dns.DNS_Q,
                opcode=dpkt.dns.DNS_QUERY,
                qd=[dpkt.dns.DNS.Q(name=f"host-{i}.example.com", type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)],
            )
            udp = dpkt.udp.UDP(sport=54321, dport=53, data=bytes(dns_q))
            audit_mod._extract_dns_from_transport(
                udp,
                dpkt,
                result,
                src_ip="127.0.0.1",
                dst_ip="127.0.0.1",
                pending_queries=pending,
            )
        key = ("127.0.0.1", "127.0.0.1", 54321, 0x1337)
        assert len(pending[key]) == audit_mod.MAX_PENDING_QNAMES_PER_KEY

    def test_parse_pcap_refuses_symlink_and_fifo(self, tmp_path):
        real_file = tmp_path / "real.pcap"
        real_file.write_bytes(_pcap_global_header())
        symlink_file = tmp_path / "link.pcap"
        symlink_file.symlink_to(real_file)

        with pytest.raises(OSError):
            audit_mod.parse_pcap(symlink_file)
        with pytest.raises(OSError):
            audit_mod._parse_basic(symlink_file)

        fifo_file = tmp_path / "pipe.pcap"
        os.mkfifo(fifo_file)
        with pytest.raises(ValueError, match="non-regular"):
            audit_mod.parse_pcap(fifo_file)
        with pytest.raises(ValueError, match="non-regular"):
            audit_mod._parse_basic(fifo_file)

    def test_execute_with_audit_rejects_symlink_and_hardens_custom_pcap_mode(self, tmp_path):
        from bui.core.model.sandbox_config import SandboxConfig
        from bui.core.net import pasta_exec

        target = tmp_path / "target.pcap"
        target.write_bytes(_pcap_global_header())
        sym = tmp_path / "sym.pcap"
        sym.symlink_to(target)

        cfg = SimpleNamespace(
            network=SimpleNamespace(bind_resolv_conf=False),
            network_filter=NetworkFilter(
                mode=NetworkMode.AUDIT,
                audit=AuditConfig(pcap_path=sym),
            ),
            runtime_bindings=None,
        )

        with pytest.raises(ValueError, match="symlink"):
            pasta_exec.execute_with_audit(
                cfg,
                None,
                lambda _c, _f: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"],
                quiet=True,
            )

        # Custom regular pcap_path outside tmp_dir gets chmod 0o600 after pasta exits
        custom_pcap = tmp_path / "custom.pcap"
        cfg.network_filter.audit.pcap_path = custom_pcap

        def _fake_run(cmd, **_kwargs):
            if cmd and cmd[0] == "pasta":
                custom_pcap.write_bytes(_pcap_global_header())
                os.chmod(custom_pcap, 0o644)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with (
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.pasta_exec.read_dns_forwarding", return_value=None),
            patch("bui.core.net.pasta_exec.subprocess.run", side_effect=_fake_run),
            patch("bui.core.net.audit.print_audit_summary"),
        ):
            rc = pasta_exec.execute_with_audit(
                cfg,
                None,
                lambda _c, _f: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"],
                quiet=True,
            )
        assert rc == 0
        assert stat.S_IMODE(custom_pcap.stat().st_mode) == 0o600


class TestCustomAuditPcapPreRecordingMode:
    """#254: Pre-existing permissive custom PCAP hardened to 0600 before recording in fg & detached modes."""

    @pytest.mark.parametrize("detach", [False, True])
    def test_preexisting_0644_custom_pcap_hardened_before_pasta_runs(self, tmp_path, detach):
        pcap_file = tmp_path / "existing.pcap"
        pcap_file.write_bytes(b"")
        os.chmod(pcap_file, 0o644)

        cfg = SimpleNamespace(
            network=SimpleNamespace(bind_resolv_conf=False),
            network_filter=NetworkFilter(mode=NetworkMode.AUDIT, audit=AuditConfig(pcap_path=pcap_file)),
            runtime_bindings=None,
        )
        mode_seen_at_launch: list[int] = []

        def _fake_runner(*_args, **_kwargs):
            mode_seen_at_launch.append(stat.S_IMODE(pcap_file.stat().st_mode))
            return 0

        def _fake_subproc_run(cmd, *_args, **_kwargs):
            if cmd and "--pcap" in cmd:
                mode_seen_at_launch.append(stat.S_IMODE(pcap_file.stat().st_mode))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with (
            patch("bui.core.net.utils.discover_host_and_lan_cidrs_with_status", return_value=([], [])),
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.pasta_exec.read_dns_forwarding", return_value=None),
            patch("bui.core.net.pasta_exec.pasta_supports_scoped_auto", return_value=True),
            patch("bui.core.net.pasta_exec._run_pasta_detached", side_effect=_fake_runner),
            patch("bui.core.net.pasta_exec.subprocess.run", side_effect=_fake_subproc_run),
            patch("bui.core.net.audit.parse_pcap", return_value=MagicMock()),
            patch("bui.core.net.audit.print_audit_summary"),
        ):
            rc = pasta_exec.execute_with_audit(
                cfg,
                None,
                lambda _c, _f: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"],
                detach=detach,
                quiet=True,
            )
        assert rc == 0
        assert mode_seen_at_launch == [0o600]
        assert stat.S_IMODE(pcap_file.stat().st_mode) == 0o600

    def test_fchmod_failure_on_permissive_custom_pcap_fails_closed(self, tmp_path):
        pcap_file = tmp_path / "perm.pcap"
        pcap_file.write_bytes(b"")
        os.chmod(pcap_file, 0o644)

        cfg = SimpleNamespace(
            network=SimpleNamespace(bind_resolv_conf=False),
            network_filter=NetworkFilter(mode=NetworkMode.AUDIT, audit=AuditConfig(pcap_path=pcap_file)),
            runtime_bindings=None,
        )
        with patch("bui.core.net.pasta_exec.os.fchmod", side_effect=PermissionError("EPERM")):
            with pytest.raises(ValueError, match="Cannot restrict existing audit capture path"):
                pasta_exec.execute_with_audit(
                    cfg,
                    None,
                    lambda _c, _f: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"],
                    detach=True,
                    quiet=True,
                )


# ---------------------------------------------------------------------------
# #219: Audit hardening & loopback audit regressions
# ---------------------------------------------------------------------------


def _pcap_global_header() -> bytes:
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def _pcap_record(packet: bytes) -> bytes:
    return struct.pack("<IIII", 0, 0, len(packet), len(packet)) + packet


def _eth_ipv4_udp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    eth = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x02\x08\x00"
    udp_len = 8 + len(payload)
    udp = struct.pack(">HHHH", sport, dport, udp_len, 0) + payload
    ip_len = 20 + len(udp)
    ip = (
        struct.pack(
            ">BBHHHBBH",
            0x45,
            0,
            ip_len,
            0,
            0x4000,
            64,
            17,
            0,
        )
        + socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
    )
    return eth + ip + udp


def _eth_ipv4_tcp(dst_ip: str, src_ip: str = "192.168.1.100") -> bytes:
    eth = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x02\x08\x00"
    ip = (
        struct.pack(">BBHHHBBH", 0x45, 0, 40, 0, 0x4000, 64, 6, 0)
        + socket.inet_aton(src_ip)
        + socket.inet_aton(dst_ip)
    )
    return eth + ip + b"\x00" * 20


def _build_dns_query(txid: int, name: str) -> bytes:
    return build_dns_query(name, txid=txid)


class TestAuditHardening:
    @pytest.mark.parametrize(
        "ip",
        ["100.64.0.1", "255.255.255.255", "0.0.0.0", "224.0.0.1", "240.0.0.1"],
    )
    def test_ipv4_non_public_classification(self, ip):
        assert _is_private_ip(ip) is True

    @pytest.mark.parametrize(
        "ip",
        [
            "fe90::1",
            "febf::1",
            "fec0::1",
            "::",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
        ],
    )
    def test_ipv6_non_public_classification(self, ip):
        assert _is_private_ipv6(ip) is True

    @pytest.mark.parametrize("ip", ["::ffff:8.8.8.8", "2606:4700:4700::1111"])
    def test_ipv6_public_classification(self, ip):
        assert _is_private_ipv6(ip) is False

    def test_dns_spoofing_rejected_and_trusted_query_response_accepted(self, tmp_path):
        pytest.importorskip("dpkt")
        pcap = tmp_path / "dns.pcap"
        # 1. Forged unsolicited response from untrusted IP 203.0.113.5
        forged_untrusted = _eth_ipv4_udp(
            "203.0.113.5",
            "192.168.1.100",
            53,
            40001,
            _build_dns_response(0x1111, "evil.example", "1.2.3.4"),
        )
        # 2. Unmatched response even from trusted resolver (no preceding query)
        forged_unmatched = _eth_ipv4_udp(
            "127.0.0.1",
            "192.168.1.100",
            53,
            40002,
            _build_dns_response(0x2222, "spoof.example", "5.6.7.8"),
        )
        # 3. Legitimate query + response from trusted resolver 127.0.0.1
        legit_q = _eth_ipv4_udp(
            "192.168.1.100",
            "127.0.0.1",
            40003,
            53,
            _build_dns_query(0x3333, "good.example"),
        )
        legit_r = _eth_ipv4_udp(
            "127.0.0.1",
            "192.168.1.100",
            53,
            40003,
            _build_dns_response(0x3333, "good.example", "93.184.216.34"),
        )

        pcap.write_bytes(
            _pcap_global_header()
            + _pcap_record(forged_untrusted)
            + _pcap_record(forged_unmatched)
            + _pcap_record(legit_q)
            + _pcap_record(legit_r)
        )

        result = parse_pcap(pcap, trusted_dns_ips=frozenset({"127.0.0.1"}))
        assert result.untrusted_dns_responses_ignored == 2
        assert "1.2.3.4" not in result.ip_to_hostname
        assert "5.6.7.8" not in result.ip_to_hostname
        assert result.ip_to_hostname.get("93.184.216.34") == "good.example"
        assert result.dns_queries.get("good.example") == ["93.184.216.34"]

    def test_empty_trusted_dns_allowlist_fails_closed(self, tmp_path):
        pytest.importorskip("dpkt")
        pcap = tmp_path / "empty-allowlist.pcap"
        legit_q = _eth_ipv4_udp(
            "192.168.1.100",
            "127.0.0.1",
            40003,
            53,
            _build_dns_query(0x3333, "good.example"),
        )
        legit_r = _eth_ipv4_udp(
            "127.0.0.1",
            "192.168.1.100",
            53,
            40003,
            _build_dns_response(0x3333, "good.example", "93.184.216.34"),
        )
        pcap.write_bytes(_pcap_global_header() + _pcap_record(legit_q) + _pcap_record(legit_r))
        result = parse_pcap(pcap, trusted_dns_ips=frozenset())
        assert result.untrusted_dns_responses_ignored == 1
        assert result.ip_to_hostname == {}

    def test_pending_queries_fifo_eviction_preserves_recent_attribution(self, tmp_path):
        pytest.importorskip("dpkt")
        pcap = tmp_path / "fifo.pcap"
        records = b""
        for idx in range(3):
            records += _pcap_record(
                _eth_ipv4_udp(
                    "192.168.1.100",
                    "127.0.0.1",
                    41000 + idx,
                    53,
                    _build_dns_query(0x1000 + idx, f"dummy{idx}.example"),
                )
            )
        records += _pcap_record(
            _eth_ipv4_udp(
                "192.168.1.100",
                "127.0.0.1",
                42000,
                53,
                _build_dns_query(0x4444, "recent.example"),
            )
        )
        records += _pcap_record(
            _eth_ipv4_udp(
                "127.0.0.1",
                "192.168.1.100",
                53,
                42000,
                _build_dns_response(0x4444, "recent.example", "93.184.216.34"),
            )
        )
        pcap.write_bytes(_pcap_global_header() + records)
        result = parse_pcap(pcap, trusted_dns_ips=frozenset({"127.0.0.1"}), max_entries=2)
        assert result.ip_to_hostname.get("93.184.216.34") == "recent.example"
        assert result.untrusted_dns_responses_ignored == 0

    def test_pcap_bounds_truncate_and_warn(self, tmp_path, capsys):
        pcap = tmp_path / "many.pcap"
        pkts = b"".join(_pcap_record(_eth_ipv4_tcp(f"8.8.{i}.1")) for i in range(1, 10))
        pcap.write_bytes(_pcap_global_header() + pkts)

        # max_packets bound (dpkt path)
        res_pkts = parse_pcap(pcap, max_packets=3)
        assert res_pkts.truncated is True
        assert "packet limit" in res_pkts.truncation_reason
        assert res_pkts.packets_processed == 3

        # max_entries bound (dpkt path)
        res_entries = parse_pcap(pcap, max_entries=2)
        assert res_entries.truncated is True
        assert "unique IP" in res_entries.truncation_reason
        assert len(res_entries.dest_ips) == 2

        # max_pcap_bytes bound (_parse_basic path)
        res_bytes = _parse_basic(pcap, max_pcap_bytes=120)
        assert res_bytes.truncated is True
        assert "byte limit" in res_bytes.truncation_reason

        res_pkts.untrusted_dns_responses_ignored = 2
        print_audit_summary(res_pkts, pcap)
        out = capsys.readouterr().out
        assert "WARNING: Audit analysis truncated" in out
        assert "Ignored 2 untrusted/unmatched DNS response" in out

    def test_detached_audit_retains_default_pcap_and_cleans_helpers(self, tmp_path, monkeypatch):
        from bui.core.net import pasta_exec

        cfg = SandboxConfig(command=["true"])
        cfg.network.network_mode = "audit"
        cfg.network.bind_resolv_conf = False

        audit_tmp = tmp_path / "bui-audit-fake"
        audit_tmp.mkdir()
        captured: dict = {}

        def _fake_detached(cmd, **kwargs):
            captured["cmd"] = cmd
            captured.update(kwargs)
            return 0

        from bui.core.net import secrets_handoff

        monkeypatch.setattr(secrets_handoff, "create_private_helper_dir", lambda prefix="": audit_tmp)
        monkeypatch.setattr(
            pasta_exec,
            "validate_filtering_requirements",
            lambda _f: ("/sbin/iptables", "/sbin/ip6tables", False),
        )
        monkeypatch.setattr(pasta_exec, "generate_pasta_args", lambda *_a, **_k: ["pasta"])
        monkeypatch.setattr(pasta_exec, "_run_detached", _fake_detached)

        rc = pasta_exec.execute_with_audit(
            cfg, None, lambda *_: ["bwrap", "--", "true"], detach=True, quiet=True, log_path=tmp_path / "launch.log"
        )
        assert rc == 0
        cleanup = captured.get("cleanup_paths", ())
        assert str(audit_tmp) not in cleanup
        assert str(audit_tmp / "launch.json") in cleanup
        assert str(audit_tmp / "audit-wrapper.sh") in cleanup
        assert str(audit_tmp / "audit.pcap") not in cleanup
        details = "\n".join(captured.get("log_details", ()))
        assert "retained on exit" in details
        assert str(audit_tmp / "audit.pcap") in details

    def test_detached_audit_with_explicit_pcap_cleans_tmp_dir(self, tmp_path, monkeypatch):
        from bui.core.net import pasta_exec

        from unittest.mock import PropertyMock

        explicit_pcap = tmp_path / "custom.pcap"
        cfg = SandboxConfig(command=["true"])
        cfg.network.network_mode = "audit"
        cfg.network.bind_resolv_conf = False
        nf = cfg.network_filter
        nf.audit.pcap_path = explicit_pcap

        audit_tmp = tmp_path / "bui-audit-explicit"
        audit_tmp.mkdir()
        captured: dict = {}

        def _fake_detached(cmd, **kwargs):
            captured.update(kwargs)
            return 0

        from bui.core.net import secrets_handoff

        monkeypatch.setattr(secrets_handoff, "create_private_helper_dir", lambda prefix="": audit_tmp)
        monkeypatch.setattr(
            pasta_exec,
            "validate_filtering_requirements",
            lambda _f: ("/sbin/iptables", "/sbin/ip6tables", False),
        )
        monkeypatch.setattr(pasta_exec, "generate_pasta_args", lambda *_a, **_k: ["pasta"])
        monkeypatch.setattr(pasta_exec, "_run_detached", _fake_detached)

        with patch.object(SandboxConfig, "network_filter", new_callable=PropertyMock, return_value=nf):
            rc = pasta_exec.execute_with_audit(
                cfg, None, lambda *_: ["bwrap", "--", "true"], detach=True, quiet=True
            )
        assert rc == 0
        assert str(audit_tmp) in captured.get("cleanup_paths", ())

    def test_clean_temp_files_skips_retained_audit_captures(self, tmp_path, capsys):
        from bui.core.runtime.cleanup import clean_temp_files

        fake_tmp = tmp_path / "tmp"
        fake_tmp.mkdir()
        retained = fake_tmp / "bui-audit-keep"
        retained.mkdir(mode=0o700)
        os.chmod(retained, 0o700)
        (retained / "audit.pcap").write_bytes(b"pcap")
        os.utime(retained, (1_000_000, 1_000_000))
        stale = fake_tmp / "bui-audit-empty"
        stale.mkdir(mode=0o700)
        os.chmod(stale, 0o700)
        (stale / "audit-wrapper.sh").write_text("#!/bin/sh\n")
        os.utime(stale, (1_000_000, 1_000_000))

        clean_temp_files(tmp_dir=fake_tmp, running_dir=tmp_path / "run")
        out = capsys.readouterr().out
        assert retained.exists()
        assert (retained / "audit.pcap").exists()
        assert "retained audit capture" in out
        assert not stale.exists()

    def test_detached_audit_without_log_prints_notice_to_stderr(self, tmp_path, monkeypatch, capsys):
        from bui.core.net import pasta_exec

        cfg = SandboxConfig(command=["true"])
        cfg.network.network_mode = "audit"
        cfg.network.bind_resolv_conf = False
        audit_tmp = tmp_path / "bui-audit-nolog"
        audit_tmp.mkdir()

        from bui.core.net import secrets_handoff

        monkeypatch.setattr(secrets_handoff, "create_private_helper_dir", lambda prefix="": audit_tmp)
        monkeypatch.setattr(
            pasta_exec,
            "validate_filtering_requirements",
            lambda _f: ("/sbin/iptables", "/sbin/ip6tables", False),
        )
        monkeypatch.setattr(pasta_exec, "generate_pasta_args", lambda *_a, **_k: ["pasta"])
        monkeypatch.setattr(pasta_exec, "_run_detached", lambda *_a, **_k: 0)

        rc = pasta_exec.execute_with_audit(
            cfg, None, lambda *_: ["bwrap", "--", "true"], detach=True, quiet=False, log_path=None, max_pcap_bytes=4096
        )
        assert rc == 0
        err = capsys.readouterr().err
        assert str(audit_tmp / "audit.pcap") in err
        assert "4.0 KB" in err
        assert "without an automatic exit summary" in err

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1" or not shutil.which("pasta"),
        reason="requires BUI_TEST_NETWORK=1 and pasta",
    )
    def test_live_pasta_audit_enforces_recording_byte_cap_and_private_modes(self, tmp_path):
        import stat
        from bui.core.net.pasta_exec import _make_audit_pasta_preexec

        cap_dir = tmp_path / "bui-audit-cap"
        cap_dir.mkdir(mode=0o700)
        pcap = cap_dir / "audit.pcap"
        cap_bytes = 2048
        py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3")
        assert py_bin

        proc = subprocess.Popen(
            [
                "pasta",
                "--config-net", "--foreground", "--quiet", "--no-splice",
                "-a", "192.0.2.2", "-n", "24", "-g", "192.0.2.1",
                "--pcap", str(pcap),
                "-t", "none", "-u", "none", "-T", "none", "-U", "none",
                "--",
                py_bin, "-c",
                "import socket, time\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                "for _ in range(40):\n"
                "    s.sendto(b'x' * 500, ('192.0.2.1', 9999))\n"
                "    time.sleep(0.01)\n",
            ],
            preexec_fn=_make_audit_pasta_preexec(cap_bytes),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        max_seen = 0
        while proc.poll() is None:
            if pcap.exists():
                max_seen = max(max_seen, pcap.stat().st_size)
            time.sleep(0.02)
        assert proc.returncode == 0
        assert pcap.exists()
        assert max_seen <= cap_bytes
        assert pcap.stat().st_size <= cap_bytes
        assert stat.S_IMODE(cap_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(pcap.stat().st_mode) == 0o600

        res = parse_pcap(pcap, max_pcap_bytes=cap_bytes)
        assert res.truncated is True
        assert "partial capture" in res.truncation_reason

    def test_max_pcap_bytes_persists_validates_and_backs_network_filter(self, tmp_path):
        """Regression (#219): max_pcap_bytes persists in profile JSON, validates strictly, and stays synced on network_filter."""
        from bui.core.profiles import Profile, ProfileValidationError, validate_config

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.network_mode = "audit"
        cfg.network.share_net = True
        cfg.network_filter.audit.max_pcap_bytes = 2048
        # Fresh property access must retain the mutated value
        assert cfg.network.max_pcap_bytes == 2048
        assert cfg.network_filter.audit.max_pcap_bytes == 2048

        profile_path = tmp_path / "audit-cap.json"
        Profile(profile_path).save(cfg)
        reloaded, _ = Profile(profile_path).load(["/bin/true"])
        assert reloaded.network.max_pcap_bytes == 2048
        assert reloaded.network_filter.audit.max_pcap_bytes == 2048

        # Invalid values fail validation strictly
        for bad in (0, -1, True, False, "128"):
            bad_cfg = SandboxConfig(command=["/bin/true"])
            bad_cfg.network.max_pcap_bytes = bad  # type: ignore[assignment]
            with pytest.raises(ProfileValidationError, match="max_pcap_bytes"):
                validate_config(bad_cfg)

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1"
        or not shutil.which("pasta")
        or not shutil.which("bwrap"),
        reason="requires BUI_TEST_NETWORK=1, pasta, and bwrap",
    )
    @pytest.mark.parametrize("compact_header", [False, True])
    def test_live_shell_launch_carries_profile_max_pcap_bytes(
        self, tmp_path, monkeypatch, capsys, compact_header
    ):
        """Regression (#219): normal shell launch announces, enforces, and analyzes saved profile max_pcap_bytes."""
        import json as _json
        from bui.core import launch
        from bui.core.compartments import create_compartment
        from bui.core.profiles import Profile

        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(mode=0o700)
        comp_root = tmp_path / "compartments"
        cap_bytes = 256

        from bui.core.model import BoundDirectory

        profile_path = profiles_dir / "audit-small.json"
        cfg = SandboxConfig(command=["/usr/bin/true"])
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cfg.bound_dirs.append(BoundDirectory(path=Path(sys_dir), readonly=True))
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.bind_resolv_conf = False
        cfg.network.max_pcap_bytes = cap_bytes
        Profile(profile_path).save(cfg)
        raw = _json.loads(profile_path.read_text(encoding="utf-8"))
        assert raw["_network_group"]["_values"]["max_pcap_bytes"] == cap_bytes

        create_compartment(
            "audit-e2e",
            policy="audit-small",
            compact_header=compact_header,
            base_dir=comp_root,
        )

        # Redirect temp audit captures into tmp_path so we can inspect the retained pcap cleanly
        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", profiles_dir)
        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", profiles_dir)
        orig_mkdtemp = tempfile.mkdtemp
        created_dirs: list[Path] = []

        def _tracked_mkdtemp(prefix="", suffix="", dir=None):
            d = orig_mkdtemp(prefix=prefix, suffix=suffix, dir=str(tmp_path) if prefix == "bui-audit-" else dir)
            if prefix == "bui-audit-":
                created_dirs.append(Path(d))
            return d

        monkeypatch.setattr("bui.core.net.pasta_exec.tempfile.mkdtemp", _tracked_mkdtemp)
        from bui.core.net import pasta_args as _pasta_args

        orig_gen = _pasta_args.generate_pasta_args

        def _dummy_route_pasta_args(*args, **kwargs):
            return [*orig_gen(*args, **kwargs), "-a", "192.0.2.2", "-n", "24", "-g", "192.0.2.1"]

        monkeypatch.setattr("bui.core.net.pasta_exec.generate_pasta_args", _dummy_route_pasta_args)

        py_cmd = [
            "/usr/bin/python3" if Path("/usr/bin/python3").exists() else shutil.which("python3"),
            "-c",
            "import socket, time\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "for _ in range(15):\n"
            "    try: s.sendto(b'x' * 300, ('192.0.2.1', 9999))\n"
            "    except OSError: pass\n"
            "    time.sleep(0.01)\n",
        ]
        rc = launch.run_compartment_command(
            "audit-e2e",
            py_cmd,
            bind_cwd=False,
            use_pty=False,
            quiet=False,
            no_secrets=True,
            base_dir=comp_root,
        )
        assert rc == 0
        out = capsys.readouterr().out
        assert "256 B" in out
        assert "100.0 MB" not in out
        assert created_dirs, "expected audit capture directory to be created"
        pcap = created_dirs[0] / "audit.pcap"
        assert pcap.exists()
        assert pcap.stat().st_size <= cap_bytes


class TestAuditLoopbackRegressions:
    """Audit mode with allow_loopback=False still records and summarizes traffic."""

    def test_audit_mode_preserved_with_allow_loopback_false(self, tmp_path):
        """Regression (#219): --no-allow-loopback must not overwrite Audit mode with filter mode or drop baseline."""
        from bui.core.compartments import apply_compartment_to_config, create_compartment
        from bui.core.compartments.model import NetworkOverrides
        from bui.core.net.pasta_exec import _build_audit_baseline_filter

        cfg = SandboxConfig(command=["/usr/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.ip_mode = "off"

        comp = create_compartment(
            "audit-nolo",
            policy="audit-pol",
            network=NetworkOverrides(allow_loopback=False),
            base_dir=tmp_path,
        )
        apply_compartment_to_config(cfg, comp, base_dir=tmp_path)
        assert cfg.network.network_mode == "audit"
        assert cfg.network.allow_loopback is False

        baseline = _build_audit_baseline_filter(allow_loopback=cfg.network.allow_loopback)
        assert "127.0.0.0/8" in baseline.ip_filter.cidrs
        assert "::1/128" in baseline.ip_filter.cidrs
        assert "10.0.0.0/8" in baseline.ip_filter.cidrs
        assert "169.254.0.0/16" in baseline.ip_filter.cidrs
        assert "fc00::/7" in baseline.ip_filter.cidrs

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1"
        or not shutil.which("pasta")
        or not shutil.which("bwrap"),
        reason="requires BUI_TEST_NETWORK=1, pasta, and bwrap",
    )
    def test_live_audit_with_no_allow_loopback_still_records_and_summarizes(
        self, tmp_path, monkeypatch, capsys
    ):
        """Regression (#219): live launch on Audit profile + allow_loopback=False captures pcap and prints summary."""
        from bui.core import launch
        from bui.core.compartments import create_compartment
        from bui.core.compartments.model import NetworkOverrides
        from bui.core.model import BoundDirectory
        from bui.core.profiles import Profile

        profiles_dir = tmp_path / "policies"
        profiles_dir.mkdir(mode=0o700)
        comp_root = tmp_path / "compartments"

        cfg = SandboxConfig(command=["/usr/bin/true"])
        for sys_dir in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
            if Path(sys_dir).exists():
                cfg.bound_dirs.append(BoundDirectory(path=Path(sys_dir), readonly=True))
        cfg.network.share_net = True
        cfg.network.network_mode = "audit"
        cfg.network.ip_mode = "off"
        cfg.network.bind_resolv_conf = False
        Profile(profiles_dir / "audit-base.json").save(cfg)

        create_compartment(
            "audit-nolo-live",
            policy="audit-base",
            network=NetworkOverrides(allow_loopback=False),
            base_dir=comp_root,
        )

        monkeypatch.setattr(launch, "BUI_PROFILES_DIR", profiles_dir)
        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", profiles_dir)
        orig_mkdtemp = tempfile.mkdtemp
        created_dirs: list[Path] = []

        def _tracked_mkdtemp(prefix="", suffix="", dir=None):
            d = orig_mkdtemp(prefix=prefix, suffix=suffix, dir=str(tmp_path) if prefix == "bui-audit-" else dir)
            if prefix == "bui-audit-":
                created_dirs.append(Path(d))
            return d

        monkeypatch.setattr("bui.core.net.pasta_exec.tempfile.mkdtemp", _tracked_mkdtemp)

        rc = launch.run_compartment_command(
            "audit-nolo-live",
            ["/usr/bin/true"],
            bind_cwd=False,
            use_pty=False,
            quiet=False,
            no_secrets=True,
            base_dir=comp_root,
        )
        assert rc == 0
        out = capsys.readouterr().out
        assert "Network auditing enabled" in out
        assert "NETWORK AUDIT RESULTS" in out
        assert created_dirs and (created_dirs[0] / "audit.pcap").exists()


class TestBatch6CustomPcapProtection373:
    """#373: Refuse --pcap inside RW mounts, foreign-owned files, symlinked/world-writable parents, and pre-create 0600."""

    def test_refuses_pcap_inside_rw_bind_or_persistent_overlay_write_dir(self, tmp_path):
        from bui.core.model import BoundDirectory, OverlayConfig
        from bui.core.net.pasta_exec import _validate_custom_pcap_path

        rw_dir = tmp_path / "cwd-rw"
        rw_dir.mkdir(mode=0o700)
        ov_upper = tmp_path / "ov-upper"
        ov_upper.mkdir(mode=0o700)
        ro_dir = tmp_path / "ro-dir"
        ro_dir.mkdir(mode=0o700)

        cfg = SandboxConfig(
            command=["/bin/true"],
            bound_dirs=[
                BoundDirectory(path=rw_dir, readonly=False),
                BoundDirectory(path=ro_dir, readonly=True),
            ],
            overlays=[
                OverlayConfig(source="/usr", dest="/app", mode="persistent", write_dir=str(ov_upper)),
            ],
        )

        # Inside RW bind -> refused
        with pytest.raises(ValueError, match="read-write bind"):
            _validate_custom_pcap_path(rw_dir / "capture.pcap", config=cfg)

        # Inside persistent overlay write_dir -> refused
        with pytest.raises(ValueError, match="persistent overlay write_dir"):
            _validate_custom_pcap_path(ov_upper / "capture.pcap", config=cfg)

        # Inside an outside private directory -> accepted & atomically pre-created 0600
        safe_dir = tmp_path / "safe-out"
        safe_dir.mkdir(mode=0o700)
        safe_pcap = safe_dir / "out.pcap"
        _validate_custom_pcap_path(safe_pcap, config=cfg)
        assert safe_pcap.is_file() and not safe_pcap.is_symlink()
        assert stat.S_IMODE(safe_pcap.stat().st_mode) == 0o600

    def test_refuses_symlinked_world_writable_or_foreign_parent_and_foreign_file(self, tmp_path):
        from bui.core.net.pasta_exec import _harden_pcap_permissions, _validate_custom_pcap_path

        # 1. Symlinked parent directory -> refused
        real_parent = tmp_path / "real_parent"
        real_parent.mkdir(mode=0o700)
        sym_parent = tmp_path / "sym_parent"
        sym_parent.symlink_to(real_parent)
        with pytest.raises(ValueError, match="symlinked parent"):
            _validate_custom_pcap_path(sym_parent / "cap.pcap")

        # 2. World-writable parent directory (/tmp or 0o777 dir) -> refused
        ww_dir = tmp_path / "world_writable"
        ww_dir.mkdir()
        ww_dir.chmod(0o777)
        try:
            with pytest.raises(ValueError, match="world-writable"):
                _validate_custom_pcap_path(ww_dir / "cap.pcap")
        finally:
            ww_dir.chmod(0o700)

        with pytest.raises(ValueError, match="owned by uid|world-writable"):
            _validate_custom_pcap_path(Path("/tmp") / "bui-test-refused-373.pcap")

        # 3. Foreign-owned existing file -> refused by both _validate and _harden
        existing = real_parent / "foreign.pcap"
        existing.write_bytes(b"")
        existing.chmod(0o600)
        real_fstat = os.fstat
        call_n = {"n": 0}

        def _fake_fstat(fd: int):
            st = real_fstat(fd)
            call_n["n"] += 1
            if stat.S_ISREG(st.st_mode):
                return os.stat_result(
                    (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, os.getuid() + 1, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
                )
            return st

        with patch("bui.core.net.pasta_exec.os.fstat", side_effect=_fake_fstat):
            with pytest.raises(ValueError, match="owned by uid"):
                _validate_custom_pcap_path(existing)
            assert _harden_pcap_permissions(existing) is False


class TestAuditDnsStdlibParserPrefilterAndFallbackWarning:
    """Verify stdlib DNS parser skips DNSSEC/HTTPS RRs, pre-filters untrusted DNS IPs, and warns on _parse_basic (#385)."""

    def test_audit_dns_handles_https_rrs_untrusted_prefilter_and_basic_fallback_warning(self, tmp_path):
        from bui.core.net.audit import (
            AuditResult,
            _extract_dns_from_transport,
            _parse_dns_response,
            parse_pcap,
        )

        qname = b"\x07example\x03com\x00"
        hdr = struct.pack("!HHHHHH", 0xBEEF, 0x8180, 1, 3, 0, 0)
        qsec = qname + struct.pack("!HH", 1, 1)
        rr_https = b"\xc0\x0c" + struct.pack("!HHIH", 65, 1, 60, 4) + b"\x00\x01\x00\x00"
        rr_rrsig = b"\xc0\x0c" + struct.pack("!HHIH", 46, 1, 60, 6) + b"\x01\x02\x03\x04\x05\x06"
        rr_a = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("93.184.216.34")
        pkt = hdr + qsec + rr_https + rr_rrsig + rr_a

        res = AuditResult()
        _parse_dns_response(pkt, res)
        assert res.dns_queries == {"example.com": ["93.184.216.34"]}

        import dpkt

        udp = dpkt.udp.UDP(sport=53, dport=54321, data=pkt)
        res2 = AuditResult()
        with patch("bui.core.net.audit._parse_dns_message", side_effect=AssertionError("should not parse")):
            _extract_dns_from_transport(
                udp,
                dpkt,
                res2,
                src_ip="8.8.8.8",
                dst_ip="10.0.0.2",
                trusted_dns_ips=frozenset({"127.0.0.1"}),
            )
        assert res2.untrusted_dns_responses_ignored == 1

        pcap = tmp_path / "empty.pcap"
        pcap.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        with patch("bui.core.net.audit._parse_with_dpkt", side_effect=ImportError("no dpkt")):
            basic_res = parse_pcap(pcap)
        assert any("dpkt" in w for w in basic_res.warnings)
