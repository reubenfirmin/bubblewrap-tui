"""Tests for DNS proxy configuration, launch commands, and DNS protocol logic."""

from __future__ import annotations

import shlex
import socket
import struct
import sys
from unittest.mock import patch

import pytest

from bui.core.model.network_filter import FilterMode, HostnameFilter
from bui.core.net import dns_proxy_script
from bui.core.net.dns_proxy import (
    DNS_PROXY_SCRIPT_PATH,
    build_dns_proxy_config,
    get_dns_proxy_init_commands,
    get_host_nameservers,
    has_host_dns,
    needs_dns_proxy,
)
from bui.core.net.dns_proxy_script import (
    MAX_COMPRESSION_DEPTH,
    DnsProxy,
    extract_response_ips,
    make_nxdomain,
    parse_qname,
    parse_query,
    validate_response,
)


from helpers.dns import build_dns_query
import ipaddress
import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from bui.core.model.network_filter import AuditConfig, IPFilter, NetworkFilter, NetworkMode
from bui.core.net.control_server import LiveNetController
from bui.core.net.dns_forward import DNSForwarding, read_dns_forwarding
from bui.core.net.dns_proxy_script import (
    _is_non_public_ip,
    _normalize_domain_pattern,
    _parse_response_answers,
    matches_pattern,
)
from bui.core.net.filtering import (
    build_pasta_bootstrap_cmd,
    create_launch_plan,
    validate_filtering_requirements,
)
from bui.core.net.iptables import generate_iptables_rules
from bui.core.net.pasta_args import generate_pasta_args
from helpers.dns import encode_qname as _encode_qname


class TestGetHostNameservers:
    """Test get_host_nameservers function."""

    def test_returns_list(self):
        result = get_host_nameservers()
        assert isinstance(result, list)

    def test_includes_localhost(self):
        mock_content = "nameserver 127.0.0.53\nnameserver 8.8.8.8"
        with patch("pathlib.Path.exists", return_value=True):
            with patch("pathlib.Path.read_text", return_value=mock_content):
                result = get_host_nameservers()
                assert "127.0.0.53" in result
                assert "8.8.8.8" in result

    def test_no_fallback(self):
        with patch("pathlib.Path.exists", return_value=False):
            assert get_host_nameservers() == []

    def test_parses_multiple_nameservers(self):
        mock_content = "nameserver 8.8.8.8\nnameserver 8.8.4.4\nnameserver 1.1.1.1"
        with patch("pathlib.Path.exists", return_value=True):
            with patch("pathlib.Path.read_text", return_value=mock_content):
                result = get_host_nameservers()
                assert result == ["8.8.8.8", "8.8.4.4", "1.1.1.1"]


class TestHasHostDns:
    """Test has_host_dns function."""

    def test_returns_true_when_nameservers_exist(self):
        with patch("pathlib.Path.exists", return_value=True):
            with patch("pathlib.Path.read_text", return_value="nameserver 8.8.8.8"):
                assert has_host_dns() is True

    def test_returns_false_when_no_nameservers(self):
        with patch("pathlib.Path.exists", return_value=False):
            assert has_host_dns() is False

    def test_returns_false_for_empty_resolv_conf(self):
        with patch("pathlib.Path.exists", return_value=True):
            with patch("pathlib.Path.read_text", return_value="# comment\nsearch example.com"):
                assert has_host_dns() is False


class TestNeedsDnsProxy:
    """Test needs_dns_proxy function."""

    def test_returns_false_when_mode_off(self):
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.OFF, hosts=["example.com"])) is False

    def test_returns_false_when_no_hosts(self):
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.BLACKLIST, hosts=[])) is False

    def test_returns_true_for_blacklist_with_hosts(self):
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["malware.com"])) is True

    def test_returns_true_for_whitelist_with_hosts(self):
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.WHITELIST, hosts=["github.com"])) is True


class TestBuildDnsProxyConfig:
    """Test build_dns_proxy_config validation and serialization."""

    def test_builds_blacklist_and_whitelist_configs(self):
        cfg_bl = build_dns_proxy_config(
            HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["a.com", "b.org"]),
            upstream_dns="8.8.8.8",
        )
        assert cfg_bl["mode"] == "blacklist"
        assert cfg_bl["hosts"] == ["a.com", "b.org"]
        assert cfg_bl["upstream_dns"] == "8.8.8.8"

        cfg_wl = build_dns_proxy_config(
            HostnameFilter(mode=FilterMode.WHITELIST, hosts=["good.com"]),
            upstream_dns="1.1.1.1",
        )
        assert cfg_wl["mode"] == "whitelist"
        assert cfg_wl["hosts"] == ["good.com"]

    def test_default_upstream_dns_from_host(self):
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        with patch("bui.core.net.dns_proxy.get_host_nameservers", return_value=["9.9.9.9"]):
            cfg = build_dns_proxy_config(hf)
            assert cfg["upstream_dns"] == "9.9.9.9"

    def test_raises_when_no_dns_available(self):
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        with patch("bui.core.net.dns_proxy.get_host_nameservers", return_value=[]):
            with pytest.raises(ValueError, match="No DNS nameservers configured"):
                build_dns_proxy_config(hf)

    def test_explicit_upstream_dns_bypasses_check(self):
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        with patch("bui.core.net.dns_proxy.get_host_nameservers", return_value=[]):
            cfg = build_dns_proxy_config(hf, upstream_dns="8.8.8.8")
            assert cfg["upstream_dns"] == "8.8.8.8"

    def test_rejects_invalid_dns_address(self):
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        with pytest.raises(ValueError, match="Invalid DNS server address"):
            build_dns_proxy_config(hf, upstream_dns='"; import os; os.system("evil"); "')

    def test_accepts_ipv4_and_ipv6_addresses(self):
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        assert build_dns_proxy_config(hf, upstream_dns="192.168.1.1")["upstream_dns"] == "192.168.1.1"
        assert (
            build_dns_proxy_config(hf, upstream_dns="2001:4860:4860::8888")["upstream_dns"]
            == "2001:4860:4860::8888"
        )

    def test_rejects_hostname_as_dns(self):
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        with pytest.raises(ValueError, match="Invalid DNS server address"):
            build_dns_proxy_config(hf, upstream_dns="dns.google.com")


class TestGetDnsProxyInitCommands:
    """Test get_dns_proxy_init_commands function."""

    def test_mentions_robind_resolv_conf(self):
        commands = get_dns_proxy_init_commands("/tmp/dns_config.json")
        assert "ro-bind" in commands
        assert "127.0.0.1" in commands

    def test_starts_proxy_in_background_with_quoted_paths(self):
        commands = get_dns_proxy_init_commands(
            "/tmp/dir with space/dns_config.json",
            pid_file="/tmp/my pid.pid",
        )
        expected = (
            f"{shlex.quote(sys.executable)} -I {shlex.quote(str(DNS_PROXY_SCRIPT_PATH))} "
            "--config '/tmp/dir with space/dns_config.json' "
            "--ready-file '/tmp/dir with space/dns_config.json.ready' "
            "--daemon </dev/null >/dev/null &"
        )
        assert expected in commands
        assert "> '/tmp/my pid.pid'" in commands

    def test_stores_pid_and_verifies_running(self):
        commands = get_dns_proxy_init_commands("/tmp/dns_config.json")
        assert "DNS_PROXY_PID=$!" in commands
        assert "kill -0 $DNS_PROXY_PID" in commands


class TestParseQname:
    """Test production DNS QNAME parser directly from dns_proxy_script."""

    def test_simple_and_nested_hostnames(self):
        assert parse_qname(build_dns_query("example.com"), 12)[0] == "example.com"
        assert parse_qname(build_dns_query("www.example.com"), 12)[0] == "www.example.com"
        assert parse_qname(build_dns_query("api.v2.service.example.com"), 12)[0] == "api.v2.service.example.com"
        assert parse_qname(build_dns_query("localhost"), 12)[0] == "localhost"

    def test_compression_pointer_loop_rejected(self):
        malicious = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01"
        qname, _, ok = parse_qname(malicious, 12)
        assert ok is False
        assert qname == ""

    def test_deep_compression_chain_limited(self):
        header = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        chain = b""
        for i in range(MAX_COMPRESSION_DEPTH + 5):
            next_offset = 12 + (i + 1) * 2
            chain += bytes([0xC0 | (next_offset >> 8), next_offset & 0xFF])
        chain += b"\x03foo\x00\x00\x01\x00\x01"
        _, _, ok = parse_qname(header + chain, 12)
        assert ok is False

    def test_compression_cycle_detected_below_depth_limit(self, monkeypatch):
        header = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        packet = header + bytes([0xC0, 14]) + bytes([0xC0, 12])

        calls = {"n": 0}
        real = dns_proxy_script.parse_qname

        def counting(data, offset, depth=0, visited=None):
            calls["n"] += 1
            return real(data, offset, depth, visited)

        monkeypatch.setattr(dns_proxy_script, "parse_qname", counting)
        _, _, ok = dns_proxy_script.parse_qname(packet, 12)
        assert ok is False
        assert calls["n"] <= 3, f"cycle not detected: {calls['n']} recursive calls"


class TestMakeNxdomain:
    """Test production NXDOMAIN response generation."""

    def test_preserves_txn_id_flags_and_question(self):
        query = build_dns_query("blocked.com")
        response = make_nxdomain(query)
        assert response[0:2] == query[0:2]
        flags = struct.unpack("!H", response[2:4])[0]
        assert flags & 0x8000
        assert (flags & 0x000F) == 3

        qend = 12
        while query[qend] != 0:
            qend += query[qend] + 1
        qend += 5
        assert query[12:qend] == response[12 : 12 + (qend - 12)]

    def test_rejects_short_query(self):
        assert make_nxdomain(b"\x00" * 11) == b""


class TestShouldBlock:
    """Test production DnsProxy.should_block matching rules."""

    def test_blacklist_rules(self):
        p = DnsProxy(upstream_dns="1.1.1.1", mode="blacklist", hosts=["evil.com"])
        assert p.should_block("evil.com") is True
        assert p.should_block("EVIL.COM") is True
        assert p.should_block("evil.com.") is True
        assert p.should_block("api.evil.com") is True
        assert p.should_block("cdn.api.evil.com") is True
        assert p.should_block("good.com") is False
        assert p.should_block("notevil.com") is False
        assert p.should_block("evil.com.attacker.com") is False

    def test_whitelist_rules(self):
        p = DnsProxy(upstream_dns="1.1.1.1", mode="whitelist", hosts=["good.com"])
        assert p.should_block("good.com") is False
        assert p.should_block("api.good.com") is False
        assert p.should_block("other.com") is True

    def test_wildcards_and_mixed_patterns(self):
        p_bl = DnsProxy(
            upstream_dns="1.1.1.1",
            mode="blacklist",
            hosts=["exact.com", "*.wildcard.com"],
        )
        assert p_bl.should_block("exact.com") is True
        assert p_bl.should_block("sub.wildcard.com") is True
        assert p_bl.should_block("wildcard.com") is False
        assert p_bl.should_block("other.com") is False

        p_wl = DnsProxy(
            upstream_dns="1.1.1.1",
            mode="whitelist",
            hosts=["*.allowed.com"],
        )
        assert p_wl.should_block("api.allowed.com") is False
        assert p_wl.should_block("allowed.com") is True
        assert p_wl.should_block("other.com") is True


class TestDnsProxyHardening:
    """Verify hardened packet parsing and dynamic BUI_DNS_ALLOW firewall updates."""

    def test_hardened_dns_proxy_rejects_malformed_queries_and_populates_bui_dns_allow(self):
        cfg = build_dns_proxy_config(
            HostnameFilter(mode=FilterMode.WHITELIST, hosts=["github.com"]),
            upstream_dns="169.254.53.53",
            deny_hosts=["gist.github.com"],
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            blocked_cidrs=["127.0.0.0/8", "169.254.0.0/16", "fc00::/7"],
        )
        proxy = DnsProxy.from_config_dict(cfg)

        # Empty hostname ALWAYS fails closed; deny override beats parent whitelist
        assert proxy.should_block("") is True
        assert proxy.should_block("api.github.com") is False
        assert proxy.should_block("gist.github.com") is True

        # Multi-question, cyclic, reserved label bits, and control chars fail closed
        multi_q = (
            b"\x12\x34\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00"
            b"\x06github\x03com\x00\x00\x01\x00\x01"
            b"\x04evil\x03com\x00\x00\x01\x00\x01"
        )
        assert parse_query(multi_q) == ("", False)
        assert parse_query(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01") == ("", False)
        assert parse_query(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x41a\x00\x00\x01\x00\x01") == ("", False)
        assert parse_query(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04a\x1b[c\x00\x00\x01\x00\x01") == ("", False)

        # Extract A + AAAA records and populate BUI_DNS_ALLOW (skipping blacklisted CIDRs)
        q = build_dns_query("github.com")
        resp_hdr = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 3, 0, 0)
        question = q[12:]
        ans1 = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("140.82.121.4")
        ans2 = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("127.0.0.1")
        ans3 = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, "2606:50c0:8000::153")
        ipv4s, ipv6s = extract_response_ips(resp_hdr + question + ans1 + ans2 + ans3)
        assert ipv4s == ["140.82.121.4", "127.0.0.1"]
        assert ipv6s == ["2606:50c0:8000::153"]

        calls: list[list[str]] = []
        with patch.object(dns_proxy_script.subprocess, "run", side_effect=lambda cmd, **kw: calls.append(cmd)):
            proxy.allow_resolved_ips(ipv4s, ipv6s)

        assert ["/sbin/iptables", "-w", "5", "-A", "BUI_DNS_ALLOW", "-d", "140.82.121.4/32", "-j", "ACCEPT"] in calls
        assert ["/sbin/ip6tables", "-w", "5", "-A", "BUI_DNS_ALLOW", "-d", "2606:50c0:8000::153/128", "-j", "ACCEPT"] in calls
        assert not any("127.0.0.1" in arg for cmd in calls for arg in cmd)

    def test_validate_response_checks_txid_qr_and_question(self):
        """Regression (#187): mismatched TXID, QR=0, QDCOUNT!=1, or wrong question are rejected."""
        q = build_dns_query("GitHub.COM", qtype=1)
        question = q[12:]
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("140.82.121.4")

        # Valid 0x20 case-insensitive response
        valid_q_lower = build_dns_query("github.com", qtype=1)[12:]
        valid_resp = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + valid_q_lower + ans
        assert validate_response(q, valid_resp) is True

        # Wrong TXID
        bad_txid = struct.pack("!HHHHHH", 0x9999, 0x8180, 1, 1, 0, 0) + question + ans
        assert validate_response(q, bad_txid) is False

        # QR=0 (query flag instead of response)
        bad_qr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 1, 0, 0) + question + ans
        assert validate_response(q, bad_qr) is False

        # Wrong QNAME
        wrong_name = build_dns_query("evil.com", qtype=1)[12:]
        bad_qname = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + wrong_name + ans
        assert validate_response(q, bad_qname) is False

        # Wrong QTYPE (AAAA instead of A)
        wrong_type = build_dns_query("github.com", qtype=28)[12:]
        bad_qtype = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + wrong_type + ans
        assert validate_response(q, bad_qtype) is False

    def test_cname_chain_follows_legitimate_cdn_ignores_unrelated_and_blocks_denied(self):
        """Regression (#187): follow valid CNAME chains, drop piggybacked RRs, and block denied CNAMEs."""
        def _enc_name(host: str) -> bytes:
            return b"".join(bytes([len(p)]) + p.encode("ascii") for p in host.split(".")) + b"\x00"

        q = build_dns_query("api.github.com")
        question = q[12:]
        cdn_wire = _enc_name("lb.cdn.example")
        evil_wire = _enc_name("piggyback.evil")

        # 1. Legitimate CNAME + A, plus an unrelated piggybacked A record for piggyback.evil
        rr_cname = _enc_name("api.github.com") + struct.pack("!HHIH", 5, 1, 60, len(cdn_wire)) + cdn_wire
        rr_cdn_a = cdn_wire + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("140.82.121.4")
        rr_evil_a = evil_wire + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("198.51.100.77")
        resp = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 3, 0, 0) + question + rr_cname + rr_cdn_a + rr_evil_a

        v4, v6 = extract_response_ips(resp, expected_qname="api.github.com", deny_hosts=["gist.github.com"])
        assert v4 == ["140.82.121.4"]
        assert v6 == []

        # 2. CNAME cloaking into a denied host returns no IPs and handle_packet replies NXDOMAIN
        denied_wire = _enc_name("gist.github.com")
        rr_denied_cname = _enc_name("api.github.com") + struct.pack("!HHIH", 5, 1, 60, len(denied_wire)) + denied_wire
        rr_denied_a = denied_wire + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("140.82.121.5")
        resp_cloaked = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0) + question + rr_denied_cname + rr_denied_a

        v4_d, v6_d = extract_response_ips(resp_cloaked, expected_qname="api.github.com", deny_hosts=["gist.github.com"])
        assert v4_d == [] and v6_d == []

        proxy = DnsProxy(
            upstream_dns="169.254.53.53",
            mode="whitelist",
            hosts=["github.com"],
            deny_hosts=["gist.github.com"],
            iptables_path="/sbin/iptables",
        )
        sent: list[bytes] = []
        ipt_calls: list[list[str]] = []

        class FakeSock:
            def sendto(self, payload: bytes, _addr) -> None:
                sent.append(payload)

        proxy._inflight_sem.acquire()
        with patch.object(proxy, "forward", return_value=resp_cloaked), \
             patch.object(dns_proxy_script.subprocess, "run", side_effect=lambda cmd, **kw: ipt_calls.append(cmd)):
            proxy.handle_packet(FakeSock(), q, ("127.0.0.1", 55555))

        assert len(sent) == 1
        assert (struct.unpack("!H", sent[0][2:4])[0] & 0x000F) == 3  # NXDOMAIN
        assert ipt_calls == []

    def test_forward_uses_connected_udp_socket_rejecting_spoofed_peer(self):
        """Regression (#187): connected UDP socket drops forged replies from a rogue local sender."""
        import threading
        import time

        q = build_dns_query("github.com")
        question = q[12:]
        forged_resp = (
            struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
            + question
            + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("198.51.100.99")
        )
        real_resp = (
            struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
            + question
            + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("140.82.121.4")
        )

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rogue:
            upstream.bind(("127.0.0.1", 0))
            rogue.bind(("127.0.0.1", 0))
            upstream_port = upstream.getsockname()[1]

            def server_thread() -> None:
                upstream.settimeout(2.0)
                _data, client_addr = upstream.recvfrom(4096)
                # Rogue local process races a forged reply from a different source port
                rogue.sendto(forged_resp, client_addr)
                time.sleep(0.05)
                # Real upstream responds shortly after
                upstream.sendto(real_resp, client_addr)

            t = threading.Thread(target=server_thread, daemon=True)
            t.start()

            proxy = DnsProxy(upstream_dns="127.0.0.1", upstream_port=upstream_port)
            got = proxy.forward(q)
            t.join(timeout=2.0)

        assert got == real_resp
        assert extract_response_ips(got, expected_qname="github.com") == (["140.82.121.4"], [])

    def test_whitelist_only_blocks_private_rebinding_honors_ttl_and_checks_ipt_rc(self):
        """Regression (#193): reject private/metadata IPs even with empty blocked_cidrs, expire TTLs, check ipt rc."""
        from types import SimpleNamespace

        proxy = DnsProxy(
            upstream_dns="169.254.53.53",
            mode="whitelist",
            hosts=["github.com"],
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            blocked_cidrs=[],  # ip_mode="off", hostname_mode="whitelist"
        )
        calls: list[list[str]] = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            return SimpleNamespace(returncode=0)

        with patch.object(dns_proxy_script.subprocess, "run", side_effect=fake_run):
            proxy.allow_resolved_ips(
                ["169.254.169.254", "192.168.1.1", "127.0.0.1", "140.82.121.4"],
                ["fc00::1", "::ffff:169.254.169.254", "2606:50c0:8000::153"],
                v4_ttls={"140.82.121.4": 20},
                now=1000.0,
            )

        assert ["/sbin/iptables", "-w", "5", "-A", "BUI_DNS_ALLOW", "-d", "140.82.121.4/32", "-j", "ACCEPT"] in calls
        assert ["/sbin/ip6tables", "-w", "5", "-A", "BUI_DNS_ALLOW", "-d", "2606:50c0:8000::153/128", "-j", "ACCEPT"] in calls
        for forbidden in ("169.254.169.254", "192.168.1.1", "127.0.0.1", "fc00::1"):
            assert not any(forbidden in arg for cmd in calls for arg in cmd)

        # After TTL expires (t=1025 > 1000 + 20), next insert prunes expired entry with -D
        calls.clear()
        with patch.object(dns_proxy_script.subprocess, "run", side_effect=fake_run):
            proxy.allow_resolved_ips(["140.82.121.5"], [], v4_ttls={"140.82.121.5": 60}, now=1025.0)
        assert ["/sbin/iptables", "-w", "5", "-D", "BUI_DNS_ALLOW", "-d", "140.82.121.4/32", "-j", "ACCEPT"] in calls

        # Failed iptables invocation (returncode != 0) must return False and NOT cache the IP (#193, #417)
        with patch.object(
            dns_proxy_script.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=1),
        ):
            ok_fail = proxy.allow_resolved_ips(["140.82.121.9"], [], now=1030.0)
        assert ok_fail is False
        assert "140.82.121.9" not in proxy._allowed_v4

    def test_failed_flush_skips_ack_and_retries_and_stale_answer_rejected(self, tmp_path):
        """Regression (#193, #201): flush failure holds ack until retry, failed delete stays cached, stale gen blocked, TCP deadline."""
        import json
        import time
        from types import SimpleNamespace

        rules_file = tmp_path / "rules.json"
        ack_file = tmp_path / "rules.json.ack"
        rules_file.write_text(json.dumps({"generation": 1, "mode": "whitelist", "hosts": ["example.com"]}))

        proxy = DnsProxy(
            upstream_dns="169.254.53.53",
            mode="whitelist",
            hosts=["example.com"],
            rules_file=str(rules_file),
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
        )
        proxy._allowed_v4["140.82.121.4"] = 100.0
        proxy._allowed_v6["2606:50c0:8000::153"] = 100.0

        # 1. Simulated flush failure must NOT write .ack and must keep failed cache entries
        with patch.object(
            dns_proxy_script.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=1),
        ):
            proxy.reload_rules()
        assert not ack_file.exists()
        assert "140.82.121.4" in proxy._allowed_v4
        assert proxy._pending_flush_retry is True

        # Retry succeeds via prune_expired() -> flushes and writes .ack
        with patch.object(
            dns_proxy_script.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=0),
        ):
            proxy.prune_expired(now=50.0)
        assert ack_file.read_text(encoding="utf-8").strip() == "1"
        assert not proxy._allowed_v4 and not proxy._allowed_v6
        assert proxy._pending_flush_retry is False

        # 2. Failed -D (and -C reports rule exists) must retain cache entry for retry
        proxy._allowed_v4["140.82.121.5"] = 200.0
        with patch.object(
            dns_proxy_script.subprocess,
            "run",
            side_effect=lambda cmd, **k: SimpleNamespace(returncode=(0 if "-C" in cmd else 1)),
        ):
            proxy.prune_expired(now=250.0)
        assert "140.82.121.5" in proxy._allowed_v4

        # 3. Stale in-flight answer whose generation changed after domain removal must NOT repopulate BUI_DNS_ALLOW
        rules_file.write_text(json.dumps({"generation": 2, "mode": "whitelist", "hosts": ["other.com"]}))
        with patch.object(
            dns_proxy_script.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=0),
        ):
            proxy.reload_rules()
        assert proxy.allow_resolved_ips(
            ["140.82.121.8"],
            [],
            expected_generation=1,
            qname="example.com",
        ) is False
        assert "140.82.121.8" not in proxy._allowed_v4

        # 4. _recv_exact honors total monotonic deadline
        class _TrickleSock:
            def __init__(self):
                self.timeouts: list[float] = []

            def settimeout(self, t):
                self.timeouts.append(t)

            def recv(self, _n):
                time.sleep(0.02)
                return b"x"

        tsock = _TrickleSock()
        got = DnsProxy._recv_exact(tsock, 100, deadline=time.monotonic() + 0.05)  # type: ignore[arg-type]
        assert got == b""
        assert tsock.timeouts and all(t > 0 for t in tsock.timeouts)

    def test_expiry_retains_entry_on_indeterminate_check_and_tcp_deadline_includes_upstream(self, tmp_path):
        """Regression (#193, #201): exit code 4 retains entry; slow upstream obeys total TCP deadline."""
        import socket
        import struct
        import threading
        import time
        from types import SimpleNamespace
        from unittest.mock import patch

        from bui.core.net.dns_proxy_script import DnsProxy

        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            upstream_port=53,
            mode="whitelist",
            hosts=["example.com"],
            iptables_path="/sbin/iptables",
            ip6tables_path="",
        )
        # 1. Both -D and -C returning exit code 4 (xtables lock error) must retain cache entry
        proxy._allowed_v4["198.51.100.10"] = time.monotonic() - 10.0
        with patch(
            "bui.core.net.dns_proxy_script.subprocess.run",
            return_value=SimpleNamespace(returncode=4),
        ):
            proxy.prune_expired(now=time.monotonic())
        assert "198.51.100.10" in proxy._allowed_v4

        # Exit code 1 from -C confirms absence and allows pruning
        def _run_absent(cmd, **_kw):
            return SimpleNamespace(returncode=1 if "-C" in cmd else 4)

        with patch("bui.core.net.dns_proxy_script.subprocess.run", side_effect=_run_absent):
            proxy.prune_expired(now=time.monotonic())
        assert "198.51.100.10" not in proxy._allowed_v4

        # 2. Slow upstream TCP stub must be cut off by handle_tcp_client's total deadline
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        upstream_port = srv.getsockname()[1]
        release_ev = threading.Event()

        def _slow_upstream():
            try:
                conn, _ = srv.accept()
                with conn:
                    release_ev.wait(timeout=1.0)
            except OSError:
                pass
            finally:
                srv.close()

        t = threading.Thread(target=_slow_upstream, daemon=True)
        t.start()

        proxy2 = DnsProxy(
            upstream_dns="127.0.0.1",
            upstream_port=upstream_port,
            mode="whitelist",
            hosts=["example.com"],
        )
        q = build_dns_query("example.com")
        c_left, c_right = socket.socketpair()
        try:
            c_right.sendall(struct.pack("!H", len(q)) + q)
            assert proxy2._tcp_inflight_sem.acquire(blocking=False)
            start = time.monotonic()
            proxy2.handle_tcp_client(c_left, total_timeout=0.06)
            elapsed = time.monotonic() - start
            # Worker slot must be released well under the 5s default forward_tcp timeout
            assert elapsed < 0.20, f"handle_tcp_client held worker for {elapsed:.3f}s"
            assert proxy2._tcp_inflight_sem.acquire(blocking=False)
            proxy2._tcp_inflight_sem.release()
        finally:
            release_ev.set()
            c_right.close()
            t.join(timeout=2.0)

    def test_tcp_worker_bounds_slow_allowlist_helper_by_deadline(self, tmp_path):
        """Regression (#201): slow iptables helper must not exceed TCP worker budget or record grant."""
        import stat
        import time

        fast_ipt = tmp_path / "fast-ipt"
        fast_ipt.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fast_ipt.chmod(fast_ipt.stat().st_mode | stat.S_IXUSR)

        slow_ipt = tmp_path / "slow-ipt"
        slow_ipt.write_text("#!/bin/sh\nsleep 0.15\nexit 0\n", encoding="utf-8")
        slow_ipt.chmod(slow_ipt.stat().st_mode | stat.S_IXUSR)

        def _make_synthetic_a_resp(query: bytes, ip: str = "93.184.216.34") -> bytes:
            # Header: same ID, QR=1, AA=1, QDCOUNT=1, ANCOUNT=1
            hdr = query[:2] + b"\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00"
            question = query[12:]
            # Pointer to qname (0xc00c), TYPE A, CLASS IN, TTL 60, RDLENGTH 4, IPv4
            answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(ip)
            return hdr + question + answer

        q = build_dns_query("example.com")

        # 1. Fast helper succeeds quickly and records grant
        proxy_fast = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["example.com"],
            iptables_path=str(fast_ipt),
        )
        proxy_fast.forward_tcp = lambda data, deadline=None: _make_synthetic_a_resp(data)  # type: ignore[method-assign]
        c_left, c_right = socket.socketpair()
        try:
            c_right.sendall(struct.pack("!H", len(q)) + q)
            assert proxy_fast._tcp_inflight_sem.acquire(blocking=False)
            start = time.monotonic()
            proxy_fast.handle_tcp_client(c_left, total_timeout=0.05)
            elapsed = time.monotonic() - start
            c_right.settimeout(0.1)
            resp = c_right.recv(4096)
            assert elapsed < 0.08
            assert len(resp) > 2
            assert "93.184.216.34" in proxy_fast._allowed_v4
        finally:
            c_right.close()

        # 2. Slow helper (150ms) aborted near 50ms budget; no response sent, no grant recorded, slot released
        proxy_slow = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["example.com"],
            iptables_path=str(slow_ipt),
        )
        proxy_slow.forward_tcp = lambda data, deadline=None: _make_synthetic_a_resp(data)  # type: ignore[method-assign]
        c_left2, c_right2 = socket.socketpair()
        try:
            c_right2.sendall(struct.pack("!H", len(q)) + q)
            assert proxy_slow._tcp_inflight_sem.acquire(blocking=False)
            start = time.monotonic()
            proxy_slow.handle_tcp_client(c_left2, total_timeout=0.05)
            elapsed = time.monotonic() - start
            c_right2.settimeout(0.1)
            assert c_right2.recv(4096) == b""
            assert elapsed < 0.12, f"slow helper held worker for {elapsed:.3f}s"
            assert "93.184.216.34" not in proxy_slow._allowed_v4
            assert proxy_slow._tcp_inflight_sem.acquire(blocking=False)
            proxy_slow._tcp_inflight_sem.release()
        finally:
            c_right2.close()

    def test_partial_grant_rollback_retains_pending_removal_and_protects_newer_grant(self):
        """Regression (#193): multiset chain prevents duplicate rules on renew and tracks timed-out appends."""
        import subprocess
        import time
        from bui.core.net.dns_proxy_script import DNS_ALLOW_CHAIN

        # Use a list (multiset) to mirror real iptables chains where duplicate -A adds 2 rules
        # and a single -D removes only 1 copy.
        rules: list[str] = []
        mode = {"delete_rc": 4, "check_rc": 4, "fail_second_append": True, "timeout_after_append": False}
        appends = {"n": 0}

        def _fake_subproc(cmd, **_kw):
            if "-A" in cmd and DNS_ALLOW_CHAIN in cmd:
                appends["n"] += 1
                if mode["fail_second_append"] and appends["n"] == 2:
                    return subprocess.CompletedProcess(cmd, 1, "", "")
                ip_cidr = cmd[cmd.index("-d") + 1]
                rules.append(ip_cidr)
                if mode["timeout_after_append"]:
                    # Helper applied the rule then timed out before reporting success
                    time.sleep(0.06)
                    raise subprocess.TimeoutExpired(cmd, timeout=0.02)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if "-D" in cmd and DNS_ALLOW_CHAIN in cmd:
                if mode["delete_rc"] != 0:
                    return subprocess.CompletedProcess(cmd, mode["delete_rc"], "", "")
                ip_cidr = cmd[cmd.index("-d") + 1]
                if ip_cidr in rules:
                    rules.remove(ip_cidr)
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                return subprocess.CompletedProcess(cmd, 1, "", "")
            if "-C" in cmd and DNS_ALLOW_CHAIN in cmd:
                if mode["check_rc"] != 0:
                    return subprocess.CompletedProcess(cmd, mode["check_rc"], "", "")
                ip_cidr = cmd[cmd.index("-d") + 1]
                return subprocess.CompletedProcess(cmd, 0 if ip_cidr in rules else 1, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["example.com"],
            iptables_path="/sbin/iptables",
        )
        with patch("bui.core.net.dns_proxy_script.subprocess.run", side_effect=_fake_subproc):
            # 1. Partial two-address commit with exit-4 failure on rollback -D and -C
            ok = proxy.allow_resolved_ips(
                ["93.184.216.34", "93.184.216.35"],
                [],
                now=100.0,
                deadline=time.monotonic() + 2.0,
            )
            assert ok is False
            assert rules.count("93.184.216.34/32") == 1
            assert "93.184.216.34" not in proxy._allowed_v4
            assert (False, "93.184.216.34") in proxy._pending_removals

            # 2. Retry while still returning exit 4 -> stays queued
            proxy.prune_expired(now=101.0)
            assert (False, "93.184.216.34") in proxy._pending_removals
            assert rules.count("93.184.216.34/32") == 1

            # 3. Renewing while -C is indeterminate (exit 4) refuses to append a duplicate
            mode["fail_second_append"] = False
            assert proxy.allow_resolved_ips(
                ["93.184.216.34"],
                [],
                now=102.0,
                deadline=time.monotonic() + 2.0,
            ) is False
            assert rules.count("93.184.216.34/32") == 1
            assert (False, "93.184.216.34") in proxy._pending_removals

            # 4. Renewing when -C confirms existing rule (rc=0) reuses single rule (count stays 1, NOT 2)
            mode["check_rc"] = 0
            assert proxy.allow_resolved_ips(
                ["93.184.216.34"],
                [],
                now=105.0,
                v4_ttls={"93.184.216.34": 60},
                deadline=time.monotonic() + 2.0,
            ) is True
            assert rules.count("93.184.216.34/32") == 1
            assert "93.184.216.34" in proxy._allowed_v4
            assert (False, "93.184.216.34") not in proxy._pending_removals

            # 5. Even if a stale removal existed with an older seq, drain must NOT delete newer grant
            proxy._pending_removals[(False, "93.184.216.34")] = 0
            mode["delete_rc"] = 0
            proxy.prune_expired(now=110.0)
            assert rules.count("93.184.216.34/32") == 1
            assert "93.184.216.34" in proxy._allowed_v4
            assert (False, "93.184.216.34") not in proxy._pending_removals

            # 6. After renewed TTL expires -> chain holds ZERO rules
            proxy.prune_expired(now=200.0)
            assert rules.count("93.184.216.34/32") == 0
            assert "93.184.216.34" not in proxy._allowed_v4
            assert (False, "93.184.216.34") not in proxy._pending_removals

            # 7. Indeterminate append (helper adds rule then times out) MUST be queued and cleaned up
            rules.clear()
            mode["delete_rc"] = 4
            mode["check_rc"] = 4
            mode["timeout_after_append"] = True
            assert proxy.allow_resolved_ips(
                ["93.184.216.36"],
                [],
                now=210.0,
                deadline=time.monotonic() + 0.04,
            ) is False
            assert rules.count("93.184.216.36/32") == 1
            assert "93.184.216.36" not in proxy._allowed_v4
            assert (False, "93.184.216.36") in proxy._pending_removals

            mode["timeout_after_append"] = False
            mode["delete_rc"] = 0
            mode["check_rc"] = 0
            proxy.prune_expired(now=211.0)
            assert rules.count("93.184.216.36/32") == 0
            assert (False, "93.184.216.36") not in proxy._pending_removals

    def test_tcp_worker_does_not_stall_when_log_lock_held(self, tmp_path):
        """Regression (#201): held _log_lock never stalls TCP worker permits past budget."""
        import threading
        import time

        def _make_synthetic_a_resp(query: bytes, ip: str = "93.184.216.34") -> bytes:
            hdr = query[:2] + b"\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00"
            question = query[12:]
            answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(ip)
            return hdr + question + answer

        log_file = tmp_path / "dns.jsonl"
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["example.com"],
            log_file=str(log_file),
        )
        proxy.forward_tcp = lambda data, deadline=None: _make_synthetic_a_resp(data)  # type: ignore[method-assign]
        q = build_dns_query("example.com")

        # Hold _log_lock for 300ms while TCP worker runs with 50ms budget
        proxy._log_lock.acquire()
        released = threading.Event()

        def _release():
            time.sleep(0.30)
            proxy._log_lock.release()
            released.set()

        t = threading.Thread(target=_release, daemon=True)
        t.start()
        c_left, c_right = socket.socketpair()
        try:
            c_right.sendall(struct.pack("!H", len(q)) + q)
            assert proxy._tcp_inflight_sem.acquire(blocking=False)
            start = time.monotonic()
            proxy.handle_tcp_client(c_left, total_timeout=0.05)
            elapsed = time.monotonic() - start
            c_right.settimeout(0.1)
            resp = c_right.recv(4096)
            assert len(resp) > 2
            assert elapsed < 0.05, f"held _log_lock stalled TCP worker for {elapsed:.3f}s"
            # Permit must be released immediately on completion
            assert proxy._tcp_inflight_sem.acquire(blocking=False)
            proxy._tcp_inflight_sem.release()
        finally:
            c_right.close()
            released.wait(timeout=1.0)
            t.join(timeout=1.0)

        # Once _log_lock is released, background writer flushes the queued entry to disk
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if log_file.exists() and "example.com" in log_file.read_text(encoding="utf-8"):
                break
            time.sleep(0.01)
        assert log_file.exists()
        assert "example.com" in log_file.read_text(encoding="utf-8")

    def test_tcp_worker_bounds_state_lock_wait_and_cache_eviction(self, tmp_path):
        """Regression (#201, #327): held state lock and slow eviction helper both respect TCP deadline.

        Synchronization & scheduling margin (#327):
        - Part 1 holds ``_state_lock`` on a helper thread until *after*
          ``handle_tcp_client()`` returns (with a 2.0 s watchdog release so an
          unbounded wait would fail deterministically instead of hanging CI).
          The worker must return with ``lock_released_early is False`` and well
          below the 2.0 s watchdog (permitted scheduling margin: 0.50 s for a
          0.05 s deadline under ``--cov-branch`` instrumentation).
        - Part 2 uses a single-process slow ``-D`` eviction helper that sleeps
          2.0 s before writing a completion marker. With ``total_timeout=0.05``,
          the worker must kill the helper before it finishes (marker absent),
          leave the new IP uncached, and finish within the 0.50 s scheduling
          margin (4x shorter than the 2.0 s helper sleep so a missed deadline
          fails both on the marker check and elapsed time).
        - Part 3 (negative control) verifies that when ``total_timeout`` covers
          a short eviction helper (0.04 s vs 0.50 s budget), the helper runs to
          completion and writes its marker, confirming the marker check detects
          an unaborted helper.
        """
        import stat
        import sys
        import threading
        import time
        from bui.core.net.dns_proxy_script import MAX_DYNAMIC_ALLOW_IPS

        def _make_synthetic_a_resp(query: bytes, ip: str = "93.184.216.34") -> bytes:
            hdr = query[:2] + b"\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00"
            question = query[12:]
            answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(ip)
            return hdr + question + answer

        q = build_dns_query("example.com")

        # 1. Held state lock (controlled Event synchronization + 2.0s watchdog)
        proxy_lock = DnsProxy(upstream_dns="127.0.0.1", mode="whitelist", hosts=["example.com"])
        lock_acquired = threading.Event()
        release_lock = threading.Event()
        watchdog_fired = threading.Event()

        def _hold_state_lock() -> None:
            proxy_lock._state_lock.acquire()
            lock_acquired.set()
            try:
                if not release_lock.wait(timeout=2.0):
                    watchdog_fired.set()
            finally:
                proxy_lock._state_lock.release()

        t = threading.Thread(target=_hold_state_lock, daemon=True)
        t.start()
        assert lock_acquired.wait(timeout=1.0)
        c_left, c_right = socket.socketpair()
        try:
            c_right.sendall(struct.pack("!H", len(q)) + q)
            assert proxy_lock._tcp_inflight_sem.acquire(blocking=False)
            start = time.monotonic()
            proxy_lock.handle_tcp_client(c_left, total_timeout=0.05)
            elapsed = time.monotonic() - start
            lock_held_at_return = not watchdog_fired.is_set() and proxy_lock._state_lock.locked()
            c_right.settimeout(0.1)
            assert c_right.recv(4096) == b""
            assert lock_held_at_return, "worker waited until watchdog released _state_lock (missed deadline)"
            # 0.05s deadline + 0.45s documented scheduling margin under branch coverage
            assert elapsed < 0.50, f"held state lock stalled worker for {elapsed:.3f}s"
        finally:
            release_lock.set()
            c_right.close()
            t.join(timeout=1.0)

        # 2. Full cache (1024 entries) + slow 2.0s -D helper -> aborted on 50ms deadline, new grant NOT cached
        evict_marker = tmp_path / "evict-completed.marker"
        evict_ipt = tmp_path / "slow-evict-ipt"
        evict_ipt.write_text(
            f"#!{sys.executable}\n"
            "import pathlib, sys, time\n"
            "if '-C' in sys.argv:\n"
            "    sys.exit(1)\n"
            "if '-D' in sys.argv:\n"
            "    time.sleep(2.0)\n"
            f"    pathlib.Path({str(evict_marker)!r}).write_text('done')\n",
            encoding="utf-8",
        )
        evict_ipt.chmod(evict_ipt.stat().st_mode | stat.S_IXUSR)

        proxy_evict = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["example.com"],
            iptables_path=str(evict_ipt),
        )
        now = time.monotonic()
        for idx in range(MAX_DYNAMIC_ALLOW_IPS):
            ip = f"198.51.{(idx >> 8) & 0xff}.{idx & 0xff}"
            proxy_evict._allowed_v4[ip] = now + 300.0
        proxy_evict.forward_tcp = lambda data, deadline=None: _make_synthetic_a_resp(data, "93.184.216.34")  # type: ignore[method-assign]

        c_left2, c_right2 = socket.socketpair()
        try:
            c_right2.sendall(struct.pack("!H", len(q)) + q)
            assert proxy_evict._tcp_inflight_sem.acquire(blocking=False)
            start = time.monotonic()
            proxy_evict.handle_tcp_client(c_left2, total_timeout=0.05)
            elapsed = time.monotonic() - start
            c_right2.settimeout(0.1)
            assert c_right2.recv(4096) == b""
            assert not evict_marker.exists(), "slow eviction helper ran to completion (missed deadline)"
            # 0.05s deadline + 0.45s documented scheduling margin under branch coverage (4x < 2.0s helper)
            assert elapsed < 0.50, f"slow eviction stalled worker for {elapsed:.3f}s"
            assert "93.184.216.34" not in proxy_evict._allowed_v4
        finally:
            c_right2.close()

        # 3. Negative control: when deadline permits completion (0.50s > 0.02s helper), marker IS written & IP cached
        fast_marker = tmp_path / "fast-evict-completed.marker"
        fast_ipt = tmp_path / "fast-evict-ipt"
        fast_ipt.write_text(
            f"#!{sys.executable}\n"
            "import pathlib, sys, time\n"
            "if '-C' in sys.argv:\n"
            "    sys.exit(1)\n"
            "if '-D' in sys.argv:\n"
            "    time.sleep(0.02)\n"
            f"    pathlib.Path({str(fast_marker)!r}).write_text('done')\n",
            encoding="utf-8",
        )
        fast_ipt.chmod(fast_ipt.stat().st_mode | stat.S_IXUSR)

        proxy_fast = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["example.com"],
            iptables_path=str(fast_ipt),
        )
        now_fast = time.monotonic()
        for idx in range(MAX_DYNAMIC_ALLOW_IPS):
            ip = f"198.51.{(idx >> 8) & 0xff}.{idx & 0xff}"
            proxy_fast._allowed_v4[ip] = now_fast + 300.0
        proxy_fast.forward_tcp = lambda data, deadline=None: _make_synthetic_a_resp(data, "93.184.216.35")  # type: ignore[method-assign]

        c_left3, c_right3 = socket.socketpair()
        try:
            c_right3.sendall(struct.pack("!H", len(q)) + q)
            assert proxy_fast._tcp_inflight_sem.acquire(blocking=False)
            proxy_fast.handle_tcp_client(c_left3, total_timeout=0.50)
            c_right3.settimeout(0.2)
            resp_frame = c_right3.recv(4096)
            assert len(resp_frame) > 2
            assert fast_marker.exists()
            assert "93.184.216.35" in proxy_fast._allowed_v4
        finally:
            c_right3.close()

    def test_dns_proxy_init_waits_for_delayed_readiness_and_fails_on_crash_or_timeout(self, tmp_path):
        """Regression (#207): init waits past 100ms for ready-file; fails on early exit or timeout."""
        import subprocess
        import time

        ready_file = tmp_path / "proxy.ready"
        cfg_file = tmp_path / "dns.json"
        cfg_file.write_text("{}", encoding="utf-8")

        # 1. Delayed startup (250ms) succeeds cleanly once ready-file appears
        delayed_script = tmp_path / "delayed_proxy.py"
        delayed_script.write_text(
            "import argparse, pathlib, time\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--config')\n"
            "p.add_argument('--ready-file')\n"
            "p.add_argument('--daemon', action='store_true')\n"
            "a = p.parse_args()\n"
            "time.sleep(0.25)\n"
            "pathlib.Path(a.ready_file).write_text('udp+tcp\\n')\n"
            "time.sleep(1.0)\n",
            encoding="utf-8",
        )
        cmd_ok = get_dns_proxy_init_commands(
            str(cfg_file),
            script_path=delayed_script,
            ready_file=str(ready_file),
            ready_timeout_ticks=150,
        )
        start = time.monotonic()
        res_ok = subprocess.run(["/bin/sh", "-c", f"{cmd_ok}\nkill $DNS_PROXY_PID 2>/dev/null || true\n"], capture_output=True, text=True, timeout=5.0)
        elapsed = time.monotonic() - start
        assert res_ok.returncode == 0, res_ok.stderr
        assert ready_file.exists()
        assert elapsed >= 0.22

        # 2. Early crash fails immediately
        crash_script = tmp_path / "crash_proxy.py"
        crash_script.write_text("raise SystemExit(1)\n", encoding="utf-8")
        cmd_crash = get_dns_proxy_init_commands(
            str(cfg_file),
            script_path=crash_script,
            ready_file=str(tmp_path / "crash.ready"),
            ready_timeout_ticks=100,
        )
        res_crash = subprocess.run(["/bin/sh", "-c", cmd_crash], capture_output=True, text=True, timeout=5.0)
        assert res_crash.returncode == 1
        assert "failed to start" in res_crash.stderr

        # 3. Hung proxy times out and exits 1
        hang_script = tmp_path / "hang_proxy.py"
        hang_script.write_text("import time; time.sleep(10)\n", encoding="utf-8")
        cmd_hang = get_dns_proxy_init_commands(
            str(cfg_file),
            script_path=hang_script,
            ready_file=str(tmp_path / "hang.ready"),
            ready_timeout_ticks=15,
        )
        res_hang = subprocess.run(["/bin/sh", "-c", cmd_hang], capture_output=True, text=True, timeout=5.0)
        assert res_hang.returncode == 1
        assert "Timed out waiting" in res_hang.stderr

    def test_grant_table_injectable_clock_expiry_eviction_and_retry(self):
        """Regression (#272): GrantTable deterministic expiry, LRU eviction, and pending-removal retry."""
        from bui.core.net.dns_proxy_script import GrantTable

        clock_now = [1000.0]
        fail_delete = [False]
        rules: set[tuple[bool, str]] = set()

        def fake_run_ipt(is_v6: bool, args: list[str], timeout: float | None) -> bool:
            if args[0] == "-A":
                rules.add((is_v6, args[3]))
                return True
            if args[0] == "-D":
                if fail_delete[0]:
                    return False
                rules.discard((is_v6, args[3]))
                return True
            if args[0] == "-F":
                rules.clear()
                return True
            return False

        def fake_rule_exists(is_v6: bool, cidr: str, timeout: float | None) -> bool | None:
            return (is_v6, cidr) in rules

        table = GrantTable(
            has_family=lambda _is_v6: True,
            run_ipt=fake_run_ipt,
            rule_exists=fake_rule_exists,
            is_ip_blacklisted=lambda _ip: False,
            clock=lambda: clock_now[0],
            max_entries=2,
        )

        # Grant two IPs with 20s and 60s TTLs
        ok, drain = table.allow_ips(
            ["93.184.216.1", "93.184.216.2"],
            [],
            v4_ttls={"93.184.216.1": 20, "93.184.216.2": 60},
        )
        assert ok is True and drain is False
        assert set(table.allowed_v4) == {"93.184.216.1", "93.184.216.2"}

        # Adding a 3rd IP evicts LRU (93.184.216.1)
        ok, _ = table.allow_ips(["93.184.216.3"], [], v4_ttls={"93.184.216.3": 30})
        assert ok is True
        assert set(table.allowed_v4) == {"93.184.216.2", "93.184.216.3"}
        assert (False, "93.184.216.1/32") not in rules

        # Advance clock past 93.184.216.3 expiry (1030s): failed delete retains tracking until retry succeeds
        clock_now[0] = 1035.0
        fail_delete[0] = True
        table.prune_expired()
        assert "93.184.216.3" in table.allowed_v4
        fail_delete[0] = False
        table.prune_expired()
        assert "93.184.216.3" not in table.allowed_v4
        assert "93.184.216.2" in table.allowed_v4

        # Advance clock past 93.184.216.2 expiry (1060s)
        clock_now[0] = 1065.0
        table.prune_expired()
        assert not table.allowed_v4

    def test_reload_coordinator_handles_newer_generation_arriving_mid_retry(self, tmp_path):
        """Regression (#272): stale gen-1 retry never overwrites or prematurely acks gen-2 arriving mid-retry."""
        import json

        rules_file = tmp_path / "dns_rules.json"
        ack_file = tmp_path / "dns_rules.json.ack"
        rules_file.write_text(
            json.dumps({"generation": 1, "mode": "whitelist", "hosts": ["a.example"]}),
            encoding="utf-8",
        )

        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["a.example"],
            rules_file=str(rules_file),
            iptables_path="/sbin/iptables",
        )

        # 1. Gen 1 flush fails -> pending_flush_retry=True, no ack written
        with patch.object(proxy, "flush_dynamic_allowlist", return_value=False):
            proxy.reload_rules()
        assert proxy._pending_flush_retry is True
        assert not ack_file.exists()

        # 2. During gen 1 retry flush, gen 2 arrives and completes cleanly -> ack must stay "2", never reverted to "1"
        mid_retry_triggered = {"done": False}
        acks_written: list[str] = []
        real_write_ack = proxy._write_ack_atomic

        def record_ack(gen):
            acks_written.append(str(gen))
            real_write_ack(gen)

        def flush_with_gen2_mid_retry():
            if not mid_retry_triggered["done"]:
                mid_retry_triggered["done"] = True
                rules_file.write_text(
                    json.dumps({"generation": 2, "mode": "whitelist", "hosts": ["b.example"]}),
                    encoding="utf-8",
                )
                proxy.reload_rules()
            return True

        with (
            patch.object(proxy, "flush_dynamic_allowlist", side_effect=flush_with_gen2_mid_retry),
            patch.object(proxy, "_write_ack_atomic", side_effect=record_ack),
        ):
            proxy.prune_expired()

        assert acks_written == ["2"]
        assert ack_file.read_text(encoding="utf-8").strip() == "2"
        assert proxy._pending_flush_retry is False

        # 3. If gen 3 fails and gen 4 arrives mid-retry (and gen 4 itself fails), gen 3's flush
        # succeeding MUST NOT clear pending_flush_retry or prematurely ack gen 4!
        rules_file.write_text(
            json.dumps({"generation": 3, "mode": "whitelist", "hosts": ["c.example"]}),
            encoding="utf-8",
        )
        with patch.object(proxy, "flush_dynamic_allowlist", return_value=False):
            proxy.reload_rules()
        assert proxy._pending_flush_retry is True

        gen4_injected = {"done": False}

        def flush_gen3_then_gen4_fails():
            if not gen4_injected["done"]:
                gen4_injected["done"] = True
                rules_file.write_text(
                    json.dumps({"generation": 4, "mode": "whitelist", "hosts": ["d.example"]}),
                    encoding="utf-8",
                )
                proxy.reload_rules()
                return True  # gen 3's stale flush returns True AFTER gen 4 already failed
            return False  # gen 4's flush fails

        acks_written.clear()
        with (
            patch.object(proxy, "flush_dynamic_allowlist", side_effect=flush_gen3_then_gen4_fails),
            patch.object(proxy, "_write_ack_atomic", side_effect=record_ack),
        ):
            proxy.prune_expired()

        assert acks_written == []
        assert proxy._pending_flush_retry is True
        assert proxy._pending_ack_generation == 4

        # Next retry succeeds -> acknowledges gen 4 cleanly
        with (
            patch.object(proxy, "flush_dynamic_allowlist", return_value=True),
            patch.object(proxy, "_write_ack_atomic", side_effect=record_ack),
        ):
            proxy.prune_expired()
        assert acks_written == ["4"]
        assert ack_file.read_text(encoding="utf-8").strip() == "4"
        assert proxy._pending_flush_retry is False


# ---------------------------------------------------------------------------
# DNS tunneling block, rebinding hardening, CNAME/IDN, and negative responses (#244, #258)
# ---------------------------------------------------------------------------


def _make_query(name: str, qtype: int = 1, txid: int = 0x4242) -> bytes:
    header = struct.pack("!6H", txid, 0x0100, 1, 0, 0, 0)
    return header + _encode_qname(name) + struct.pack("!HH", qtype, 1)


def _make_response(qname: str, answers: list[bytes], *, txid: int = 0x4242, ancount: int | None = None) -> bytes:
    q = _encode_qname(qname) + struct.pack("!HH", 1, 1)
    count = len(answers) if ancount is None else ancount
    hdr = struct.pack("!6H", txid, 0x8180, 1, count, 0, 0)
    return hdr + q + b"".join(answers)


def _make_cname_rr(owner: str, target: str, ttl: int = 60) -> bytes:
    rdata = _encode_qname(target)
    return _encode_qname(owner) + struct.pack("!HHIH", 5, 1, ttl, len(rdata)) + rdata


def _make_a_rr(owner: str, ip: str, ttl: int = 60) -> bytes:
    rdata = socket.inet_aton(ip)
    return _encode_qname(owner) + struct.pack("!HHIH", 1, 1, ttl, 4) + rdata


class TestDnsTunnelingBlockedInWhitelistModes:
    """#244: Close recursive DNS exfiltration in IP-whitelist-only and empty-hostname-whitelist modes."""

    def test_needs_dns_proxy_true_for_empty_whitelist_and_deny_hosts(self):
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.WHITELIST, hosts=[])) is True
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.OFF, hosts=[], deny_hosts=["evil.com"])) is True
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.BLACKLIST, hosts=[], deny_hosts=["evil.com"])) is True
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.OFF, hosts=["example.com"])) is False
        assert needs_dns_proxy(HostnameFilter(mode=FilterMode.BLACKLIST, hosts=[])) is False

    def test_iptables_withholds_upstream_dns_accept_for_ip_whitelist_only(self):
        dns_fwd = DNSForwarding(servers=(("169.254.53.53", "127.0.0.53"), ("fd00::53", "::1")))
        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            ip_filter=IPFilter(mode=FilterMode.WHITELIST, cidrs=[]),
            hostname_filter=HostnameFilter(mode=FilterMode.OFF),
        )
        # Without proxy
        v4, v6 = generate_iptables_rules(nf, dns_forwarding=dns_fwd, force_dns_proxy=False)
        assert not any("169.254.53.53" in r and "-j ACCEPT" in r for r in v4)
        assert not any("fd00::53" in r and "-j ACCEPT" in r for r in v6)
        assert "iptables -A OUTPUT -d 169.254.53.53 -j DROP" in v4
        assert "ip6tables -A OUTPUT -d fd00::53 -j DROP" in v6
        assert "iptables -A OUTPUT -j DROP" in v4
        assert "ip6tables -A OUTPUT -j DROP" in v6

        # With proxy (e.g. live control active)
        v4_p, v6_p = generate_iptables_rules(nf, dns_forwarding=dns_fwd, force_dns_proxy=True)
        assert not any("169.254.53.53" in r and "-j ACCEPT" in r for r in v4_p)
        assert not any("--mark 0x53 -j ACCEPT" in r for r in v4_p)
        assert not any("--mark 0x53 -j ACCEPT" in r for r in v6_p)
        # Local proxy loopback still reachable so apps get fast NXDOMAIN
        assert "iptables -A OUTPUT -o lo -p udp --dport 53 -j ACCEPT" in v4_p

    def test_dns_proxy_blocks_all_queries_when_ip_mode_whitelist_and_dns_off(self):
        proxy = DnsProxy(upstream_dns="127.0.0.1", mode="off", ip_mode="whitelist")
        assert proxy.should_block("example.com") is True
        assert proxy.should_block("exfil.attacker.example") is True
        q = _make_query("exfil.attacker.example")
        resp = proxy._process_query(q)
        assert len(resp) >= 12
        assert (resp[3] & 0x0F) == 3  # NXDOMAIN

    def test_empty_hostname_whitelist_enables_proxy_without_control_socket(self, tmp_path):
        dns_fwd = DNSForwarding(servers=(("169.254.53.53", "127.0.0.53"),))
        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            hostname_filter=HostnameFilter(mode=FilterMode.WHITELIST, hosts=[]),
        )
        bwrap_cmd = ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"]
        plan_path = create_launch_plan(
            nf,
            bwrap_cmd,
            "/sbin/iptables",
            "/sbin/ip6tables",
            False,
            tmp_path=tmp_path,
            dns_forwarding=dns_fwd,
            control_socket_path=None,
        )
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        assert plan["dns_proxy"] is not None
        assert plan["dns_proxy"]["script_path"].endswith("dns_proxy_script.py")
        cfg = json.loads((tmp_path / "dns_config.json").read_text(encoding="utf-8"))
        assert cfg["mode"] == "whitelist"
        assert cfg["hosts"] == []

    def test_control_server_ip_whitelist_dns_off_block_does_not_open_blacklist_and_reload_updates_fw(self, tmp_path):
        rules_file = tmp_path / "dns_rules.json"
        ctrl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            dns_rules_file=rules_file,
            dns_aliases=["169.254.53.53"],
            initial_state={"ip_mode": "whitelist", "ip_cidrs": [], "dns_mode": "off"},
            dry_run=True,
        )
        v4_rules = ctrl._build_family_rules(ipv6=False)
        assert not any("0x53" in r and "ACCEPT" in r for r in v4_rules)

        # Calling dns.block in ip_mode="whitelist", dns_mode="off" must NOT switch to blacklist mode
        res = ctrl.handle_request({"cmd": "dns.block", "host": "evil.example"})
        assert res["ok"] is True
        assert ctrl.dns_mode == "off"
        assert "evil.example" in ctrl.dns_deny_hosts
        written = json.loads(rules_file.read_text(encoding="utf-8"))
        assert written["ip_mode"] == "whitelist"
        assert written["mode"] == "off"

        # Switching dns_mode -> whitelist via dns.reload triggers firewall rebuild enabling 0x53
        ctrl.applied_commands.clear()
        res2 = ctrl.handle_request({"cmd": "dns.reload", "mode": "whitelist", "hosts": ["example.com"]})
        assert res2["ok"] is True
        assert ctrl.applied_commands  # firewall was re-applied
        v4_rules_after = ctrl._build_family_rules(ipv6=False)
        assert any("0x53" in r and "ACCEPT" in r for r in v4_rules_after)


class TestDnsRebindingHardening:
    """#250: Block CGNAT, Alibaba IMDS, fec0::/10, and discovered host/IPv6 LAN CIDRs in BUI_DNS_ALLOW."""

    @pytest.mark.parametrize(
        "ip_str",
        [
            "100.64.0.1",
            "100.100.100.200",
            "::ffff:100.64.0.1",
            "::ffff:100.100.100.200",
            "fec0::1",
            "169.254.169.254",
            "127.0.0.1",
            "10.0.0.1",
            "fc00::1",
            "fe80::1",
        ],
    )
    def test_is_non_public_ip_rejects_cgnat_imds_and_site_local(self, ip_str):
        assert _is_non_public_ip(ipaddress.ip_address(ip_str)) is True

    @pytest.mark.parametrize("ip_str", ["93.184.216.34", "140.82.121.4", "2606:2800:220:1:248:1893:25c8:1946"])
    def test_is_non_public_ip_allows_global_public_ips(self, ip_str):
        assert _is_non_public_ip(ipaddress.ip_address(ip_str)) is False

    def test_allow_resolved_ips_blocks_cgnat_sitelocal_and_host_lan_unless_explicitly_allowed(self):
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["rebind.example"],
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            blocked_cidrs=["93.184.216.34/32", "2606:2800:220::/64"],
            allowed_cidrs=["100.64.0.99/32", "93.184.216.34/32"],
        )
        calls: list[list[str]] = []
        with patch(
            "bui.core.net.dns_proxy_script.subprocess.run",
            side_effect=lambda cmd, **_kw: calls.append(list(cmd)) or SimpleNamespace(returncode=0),
        ):
            ok = proxy.allow_resolved_ips(
                ["100.64.0.1", "100.100.100.200", "100.64.0.99", "93.184.216.34", "140.82.121.4"],
                ["fec0::1", "2606:2800:220::5", "2606:50c0:8000::153"],
                now=100.0,
            )
        assert ok is True
        added_dsts = {cmd[cmd.index("-d") + 1] for cmd in calls if "-A" in cmd and "-d" in cmd}
        # Blocked: CGNAT, IMDS, site-local, discovered IPv6 LAN subnet
        assert "100.64.0.1/32" not in added_dsts
        assert "100.100.100.200/32" not in added_dsts
        assert "fec0::1/128" not in added_dsts
        assert "2606:2800:220::5/128" not in added_dsts
        # Allowed: explicit allowed_cidrs overrides + unrelated global public IPs
        assert "100.64.0.99/32" in added_dsts
        assert "93.184.216.34/32" in added_dsts
        assert "140.82.121.4/32" in added_dsts
        assert "2606:50c0:8000::153/128" in added_dsts

    def test_execute_with_pasta_passes_discovered_host_lan_into_hostname_whitelist_proxy(self, tmp_path):
        from bui.core.model.sandbox_config import SandboxConfig
        from bui.core.net import pasta_exec

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        cfg.network.ip_mode = "off"
        cfg.network.hostname_mode = "whitelist"
        cfg.network.hostname_hosts = ["example.com"]
        cfg.network.dns_server = "1.1.1.1"

        captured_cfg: dict = {}

        def _fake_run_without_pty(cmd, **_kwargs):
            wrapper_path = Path(cmd[-1])
            cfg_path = wrapper_path.parent / "dns_config.json"
            captured_cfg.update(json.loads(cfg_path.read_text(encoding="utf-8")))
            return 0

        with (
            patch(
                "bui.core.net.utils.discover_host_and_lan_cidrs_with_status",
                return_value=(["93.184.216.34/32", "2606:2800:220::/64"], []),
            ),
            patch("bui.core.net.pasta_exec.validate_filtering_requirements", return_value=("/sbin/iptables", "/sbin/ip6tables", False)),
            patch("bui.core.net.pasta_exec.pasta_supports_scoped_auto", return_value=True),
            patch("bui.core.net.pasta_exec._run_without_pty", side_effect=_fake_run_without_pty),
        ):
            rc = pasta_exec.execute_with_pasta(
                cfg,
                None,
                lambda _c, _f: ["bwrap", "--unshare-user", "--cap-drop", "ALL", "--", "/bin/true"],
                use_pty=False,
                quiet=True,
            )
        assert rc == 0
        assert "93.184.216.34/32" in captured_cfg["blocked_cidrs"]
        assert "2606:2800:220::/64" in captured_cfg["blocked_cidrs"]


class TestDnsProxyReadyFdDefault:
    """#255: DnsProxy must not write to or close FD 3 unless ready_fd is explicitly set."""

    def test_ready_fd_defaults_to_none_and_does_not_touch_fd3(self, tmp_path):
        proxy = DnsProxy(upstream_dns="127.0.0.1")
        assert proxy.ready_fd is None
        proxy2 = DnsProxy.from_config_dict({"upstream_dns": "127.0.0.1"})
        assert proxy2.ready_fd is None

        # Run a real subprocess with a writable pipe dup2'd onto FD 3 and confirm
        # DnsProxy.serve_forever() never writes to or closes FD 3 when ready_fd is omitted.
        ready_file = tmp_path / "ready"
        cfg_file = tmp_path / "cfg.json"
        cfg_file.write_text(
            json.dumps({
                "upstream_dns": "127.0.0.1",
                "mode": "whitelist",
                "hosts": ["example.com"],
                "bind_host": "127.0.0.1",
                "bind_port": 0,
                "ready_file": str(ready_file),
            }),
            encoding="utf-8",
        )
        script = f"""
import fcntl, json, os, threading, time
from pathlib import Path
from bui.core.net.dns_proxy_script import DnsProxy

r_fd, w_fd = os.pipe()
r_hi = fcntl.fcntl(r_fd, fcntl.F_DUPFD, 20)
os.close(r_fd)
os.dup2(w_fd, 3)
if w_fd != 3:
    os.close(w_fd)
cfg = json.loads(Path({str(cfg_file)!r}).read_text())
proxy = DnsProxy.from_config_dict(cfg)
t = threading.Thread(target=proxy.serve_forever, daemon=True)
t.start()
deadline = time.monotonic() + 5.0
while not Path({str(ready_file)!r}).exists() and time.monotonic() < deadline:
    time.sleep(0.01)
assert Path({str(ready_file)!r}).exists(), "ready_file not created"
# FD 3 must still be open and writable with zero bytes written by DnsProxy
os.write(3, b"sentinel")
os.close(3)
data = os.read(r_hi, 64)
os.close(r_hi)
proxy.stop()
t.join(timeout=2.0)
assert data == b"sentinel", f"unexpected FD 3 data: {{data!r}}"
"""
        res = subprocess.run([sys.executable, "-c", script], text=True, capture_output=True, timeout=15)
        assert res.returncode == 0, res.stdout + res.stderr


class TestDnsProxyCnameTruncationAndIdn:
    """#258: Reject LAN-recon CNAMEs, fail closed on >64 RRs / >16 CNAMEs / malformed CNAMEs, normalize IDNs."""

    @pytest.mark.parametrize(
        "lan_target",
        ["printer.local", "1.0.0.127.in-addr.arpa", "1.0.0.0.ip6.arpa", "router.home.arpa"],
    )
    def test_cname_to_lan_recon_rejected_unless_explicitly_whitelisted(self, lan_target):
        resp = _make_response(
            "attacker.example",
            [_make_cname_rr("attacker.example", lan_target), _make_a_rr(lan_target, "93.184.216.34")],
        )
        # Rejected by default (off / blacklist / whitelist without explicit allow)
        _, _, hit_denied, _, _ = _parse_response_answers(resp, expected_qname="attacker.example")
        assert hit_denied is True

        # End-to-end in DnsProxy off/blacklist/whitelist modes
        for mode, hosts in (("off", []), ("blacklist", []), ("whitelist", ["attacker.example"])):
            proxy = DnsProxy(upstream_dns="127.0.0.1", mode=mode, hosts=hosts)
            with patch.object(proxy, "forward", return_value=resp):
                out = proxy._process_query(_make_query("attacker.example"))
            assert (out[3] & 0x0F) == 3  # NXDOMAIN

        # Allowed ONLY when explicitly whitelisted
        v4, _, hit_allowed, _, _ = _parse_response_answers(
            resp,
            expected_qname="attacker.example",
            allowed_hosts=[lan_target],
        )
        assert hit_allowed is False
        assert v4 == ["93.184.216.34"]

    def test_fail_closed_on_over_64_answers_over_16_cnames_and_malformed_cname(self):
        # 1. >64 answers -> fail closed
        answers_65 = [_make_a_rr("many.example", f"93.184.216.{(i % 200) + 1}") for i in range(65)]
        resp_65 = _make_response("many.example", answers_65)
        _, _, denied_65, _, _ = _parse_response_answers(resp_65, expected_qname="many.example")
        assert denied_65 is True

        proxy = DnsProxy(upstream_dns="127.0.0.1", mode="blacklist", hosts=["evil.example"])
        with patch.object(proxy, "forward", return_value=resp_65):
            out = proxy._process_query(_make_query("many.example"))
        assert (out[3] & 0x0F) == 3  # NXDOMAIN

        # 2. >16 CNAME chain nodes -> fail closed
        chain = [_make_cname_rr("start.example", "c1.example")]
        for i in range(1, 17):
            chain.append(_make_cname_rr(f"c{i}.example", f"c{i + 1}.example"))
        chain.append(_make_a_rr("c17.example", "93.184.216.34"))
        resp_chain = _make_response("start.example", chain)
        _, _, denied_chain, _, _ = _parse_response_answers(resp_chain, expected_qname="start.example")
        assert denied_chain is True

        # 3. Malformed CNAME rdata -> fail closed
        bad_cname_rr = _encode_qname("bad.example") + struct.pack("!HHIH", 5, 1, 60, 2) + b"\x3f\x00"
        resp_bad = _make_response("bad.example", [bad_cname_rr])
        _, _, denied_bad, _, _ = _parse_response_answers(resp_bad, expected_qname="bad.example")
        assert denied_bad is True

        # 4. Truncated answer RR -> fail closed
        trunc_rr = _encode_qname("trunc.example") + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x01\x02"
        resp_trunc = _make_response("trunc.example", [trunc_rr])
        _, _, denied_trunc, _, _ = _parse_response_answers(resp_trunc, expected_qname="trunc.example")
        assert denied_trunc is True

    def test_idn_punycode_normalization_in_proxy_and_control_server(self):
        assert _normalize_domain_pattern("Bücher.example.") == "xn--bcher-kva.example"
        assert _normalize_domain_pattern("*.Bücher.example") == "*.xn--bcher-kva.example"
        assert matches_pattern("xn--bcher-kva.example", "bücher.example") is True
        assert matches_pattern("sub.xn--bcher-kva.example", "*.bücher.example") is True

        proxy_bl = DnsProxy(upstream_dns="127.0.0.1", mode="blacklist", hosts=["bücher.example"])
        assert proxy_bl.should_block("xn--bcher-kva.example") is True
        assert proxy_bl.should_block("sub.xn--bcher-kva.example") is True
        assert proxy_bl.should_block("safe.example") is False

        proxy_wl = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["*.bücher.example"],
            deny_hosts=["secret.bücher.example"],
        )
        assert proxy_wl.should_block("app.xn--bcher-kva.example") is False
        assert proxy_wl.should_block("secret.xn--bcher-kva.example") is True

        ctrl = LiveNetController(
            dns_rules_file=Path("/tmp/unused-dry-run-rules.json"),
            initial_state={"dns_mode": "whitelist", "dns_hosts": ["*.bücher.example"]},
            dry_run=True,
        )
        res = ctrl.handle_request({"cmd": "dns.block", "host": "bücher.example"})
        assert res["ok"] is True
        assert ctrl.dns_hosts == []


class TestLiveWhitelistDnsTunnelingBlocked:
    """#244: End-to-end rootless pasta + bwrap test proving DNS tunneling is blocked."""

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1",
        reason="Set BUI_TEST_NETWORK=1 to exercise real rootless DNS/pasta networking",
    )
    @pytest.mark.parametrize("case", ["ip_whitelist_empty", "hostname_whitelist_empty"])
    @pytest.mark.parametrize("with_control", [False, True])
    def test_live_pasta_blocks_dns_tunneling_in_empty_and_ip_only_whitelists(
        self, untrusted_config, tmp_path, case, with_control
    ):
        host_resolv = tmp_path / "host-resolv.conf"
        host_resolv.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
        dns = read_dns_forwarding(host_resolv)

        untrusted_config.overlays = []
        if case == "ip_whitelist_empty":
            untrusted_config.network.ip_mode = "whitelist"
            untrusted_config.network.ip_cidrs = []
            untrusted_config.network.hostname_mode = "off"
            untrusted_config.network.hostname_hosts = []
        else:
            untrusted_config.network.ip_mode = "off"
            untrusted_config.network.ip_cidrs = []
            untrusted_config.network.hostname_mode = "whitelist"
            untrusted_config.network.hostname_hosts = []

        nf = untrusted_config.network_filter
        iptables, ip6tables, multicall = validate_filtering_requirements(nf)
        expect_proxy = (case == "hostname_whitelist_empty") or with_control

        probe_script = f"""
import errno, socket, struct
from pathlib import Path

expect_proxy = {expect_proxy!r}
resolver = next(
    line.split()[1]
    for line in Path("/etc/resolv.conf").read_text().splitlines()
    if line.startswith("nameserver ")
)
query = struct.pack("!6H", 0x55AA, 0x0100, 1, 0, 0, 0) + b"\\x05exfil\\x07example\\x03com\\x00" + struct.pack("!HH", 1, 1)

# 1. UDP query to configured resolver must NOT resolve
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(0.8)
    try:
        s.sendto(query, (resolver, 53))
        resp, _ = s.recvfrom(4096)
    except (TimeoutError, OSError):
        assert not expect_proxy, "Expected fast NXDOMAIN from local DNS proxy"
        print("UDP_DROPPED", flush=True)
    else:
        rcode = resp[3] & 0x0F
        ancount = struct.unpack("!H", resp[6:8])[0]
        assert rcode == 3 and ancount == 0, f"DNS leaked! rcode={{rcode}} ancount={{ancount}}"
        print("UDP_NXDOMAIN", flush=True)

# 2. TCP query to configured resolver must NOT resolve
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(0.8)
    err = s.connect_ex((resolver, 53))
    if err != 0:
        assert not expect_proxy, f"Expected proxy TCP listener on {{resolver}}:53, got errno {{err}}"
        print("TCP_DROPPED", flush=True)
    else:
        s.sendall(struct.pack("!H", len(query)) + query)
        hdr = s.recv(2)
        assert len(hdr) == 2, f"Truncated TCP DNS response: {{hdr!r}}"
        rlen = struct.unpack("!H", hdr)[0]
        resp = s.recv(rlen)
        rcode = resp[3] & 0x0F
        ancount = struct.unpack("!H", resp[6:8])[0]
        assert rcode == 3 and ancount == 0, f"TCP DNS leaked! rcode={{rcode}} ancount={{ancount}}"
        print("TCP_NXDOMAIN", flush=True)

# 3. Direct UDP query to pasta DNS alias 169.254.53.53:53 must NEVER succeed
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(0.5)
    try:
        s.sendto(query, ("169.254.53.53", 53))
        resp, _ = s.recvfrom(4096)
        raise AssertionError(f"Direct pasta DNS alias leaked: {{resp!r}}")
    except (TimeoutError, OSError):
        print("DIRECT_ALIAS_BLOCKED", flush=True)
"""
        untrusted_config.command = ["python3", "-c", probe_script]
        work_dir = tmp_path / "w"
        work_dir.mkdir(mode=0o700)
        ctrl_sock = (tmp_path / "c.sock") if with_control else None
        plan_path = create_launch_plan(
            nf,
            untrusted_config.build_command(),
            iptables,
            ip6tables,
            multicall,
            work_dir,
            dns_forwarding=dns,
            control_socket_path=ctrl_sock,
        )
        inner = generate_pasta_args(nf, dns_forwarding=dns) + ["--", *build_pasta_bootstrap_cmd(plan_path)]
        fixture = Path(__file__).parent / "helpers" / "dns_server.py"
        outer = [
            "pasta", "--config-net", "--quiet",
            "-a", "192.0.2.2", "-n", "24", "-g", "192.0.2.1",
            "-a", "fd00:1::2", "-g", "fd00:1::1",
            "-t", "none", "-u", "none", "-T", "none", "-U", "none",
            "--", "/bin/sh", "-c", 'exec "$@"', "bui-dns-test",
            str(Path(sys.executable).resolve()), str(fixture), "127.0.0.53",
        ]
        drop_root = ["unshare", "--user", "--map-user", "1000", "--map-group", "1000", "--"]
        result = subprocess.run(outer + drop_root + inner, text=True, capture_output=True, timeout=45)
        assert result.returncode == 0, result.stdout + result.stderr
        assert "DIRECT_ALIAS_BLOCKED" in result.stdout
        if expect_proxy:
            assert "UDP_NXDOMAIN" in result.stdout
            assert "TCP_NXDOMAIN" in result.stdout
        else:
            assert "UDP_DROPPED" in result.stdout
            assert "TCP_DROPPED" in result.stdout

    @pytest.mark.skipif(
        os.environ.get("BUI_TEST_NETWORK") != "1",
        reason="Set BUI_TEST_NETWORK=1 to exercise real rootless DNS/pasta networking",
    )
    @pytest.mark.parametrize(
        "case",
        ["default_route_blacklist_off", "default_route_blacklist_host_bl", "ip_whitelist_host_blacklist"],
    )
    def test_live_pasta_blocks_dns_tunneling_for_default_route_and_ip_wl_host_bl_357(
        self, untrusted_config, tmp_path, case
    ):
        """#357: Default-route IP blacklists (0.0.0.0/0, ::/0) and ip=whitelist+host=blacklist block DNS exfil."""
        host_resolv = tmp_path / "host-resolv.conf"
        host_resolv.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
        dns = read_dns_forwarding(host_resolv)

        untrusted_config.overlays = []
        if case == "default_route_blacklist_off":
            untrusted_config.network.ip_mode = "blacklist"
            untrusted_config.network.ip_cidrs = ["0.0.0.0/0", "::/0"]
            untrusted_config.network.hostname_mode = "off"
            untrusted_config.network.hostname_hosts = []
        elif case == "default_route_blacklist_host_bl":
            untrusted_config.network.ip_mode = "blacklist"
            untrusted_config.network.ip_cidrs = ["0.0.0.0/0", "::/0"]
            untrusted_config.network.hostname_mode = "blacklist"
            untrusted_config.network.hostname_hosts = ["blocked.example"]
        else:
            untrusted_config.network.ip_mode = "whitelist"
            untrusted_config.network.ip_cidrs = ["198.51.100.1/32"]
            untrusted_config.network.hostname_mode = "blacklist"
            untrusted_config.network.hostname_hosts = ["blocked.example"]

        nf = untrusted_config.network_filter
        iptables, ip6tables, multicall = validate_filtering_requirements(nf)
        probe_script = r"""
import socket, struct
from pathlib import Path

resolver = next(
    line.split()[1]
    for line in Path("/etc/resolv.conf").read_text().splitlines()
    if line.startswith("nameserver ")
)
query = struct.pack("!6H", 0x66BB, 0x0100, 1, 0, 0, 0) + b"\x05exfil\x07example\x03com\x00" + struct.pack("!HH", 1, 1)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(0.8)
    s.sendto(query, (resolver, 53))
    resp, _ = s.recvfrom(4096)
    rcode = resp[3] & 0x0F
    ancount = struct.unpack("!H", resp[6:8])[0]
    assert rcode == 3 and ancount == 0, f"UDP DNS leaked! rcode={rcode} ancount={ancount}"
print("UDP_NXDOMAIN", flush=True)

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(0.8)
    assert s.connect_ex((resolver, 53)) == 0
    s.sendall(struct.pack("!H", len(query)) + query)
    hdr = s.recv(2)
    assert len(hdr) == 2
    rlen = struct.unpack("!H", hdr)[0]
    resp = s.recv(rlen)
    rcode = resp[3] & 0x0F
    ancount = struct.unpack("!H", resp[6:8])[0]
    assert rcode == 3 and ancount == 0, f"TCP DNS leaked! rcode={rcode} ancount={ancount}"
print("TCP_NXDOMAIN", flush=True)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(0.5)
    try:
        s.sendto(query, ("169.254.53.53", 53))
        resp, _ = s.recvfrom(4096)
        raise AssertionError(f"Direct pasta DNS alias leaked: {resp!r}")
    except (TimeoutError, OSError):
        print("DIRECT_ALIAS_BLOCKED", flush=True)
"""
        untrusted_config.command = ["python3", "-c", probe_script]
        work_dir = tmp_path / "w"
        work_dir.mkdir(mode=0o700)
        ctrl_sock = tmp_path / "c.sock"
        plan_path = create_launch_plan(
            nf,
            untrusted_config.build_command(),
            iptables,
            ip6tables,
            multicall,
            work_dir,
            dns_forwarding=dns,
            control_socket_path=ctrl_sock,
        )
        inner = generate_pasta_args(nf, dns_forwarding=dns) + ["--", *build_pasta_bootstrap_cmd(plan_path)]
        fixture = Path(__file__).parent / "helpers" / "dns_server.py"
        outer = [
            "pasta", "--config-net", "--quiet",
            "-a", "192.0.2.2", "-n", "24", "-g", "192.0.2.1",
            "-a", "fd00:1::2", "-g", "fd00:1::1",
            "-t", "none", "-u", "none", "-T", "none", "-U", "none",
            "--", "/bin/sh", "-c", 'exec "$@"', "bui-dns-test",
            str(Path(sys.executable).resolve()), str(fixture), "127.0.0.53",
        ]
        drop_root = ["unshare", "--user", "--map-user", "1000", "--map-group", "1000", "--"]
        result = subprocess.run(outer + drop_root + inner, text=True, capture_output=True, timeout=45)
        assert result.returncode == 0, result.stdout + result.stderr
        assert "UDP_NXDOMAIN" in result.stdout
        assert "TCP_NXDOMAIN" in result.stdout
        assert "DIRECT_ALIAS_BLOCKED" in result.stdout


class TestDnsNegativeResponseValidation:
    """#258: Validate answer sections on non-zero RCODE responses without granting IPs."""

    def test_negative_response_with_lan_cname_or_excessive_answers_blocked_while_clean_nxdomain_kept(self):
        q = _make_query("attacker.example", txid=0x3333)
        # Negative NXDOMAIN carrying a CNAME to printer.local
        cname_rr = _make_cname_rr("attacker.example", "printer.local")
        nx_with_cname = (
            struct.pack("!6H", 0x3333, 0x8183, 1, 1, 0, 0)
            + _encode_qname("attacker.example")
            + struct.pack("!HH", 1, 1)
            + cname_rr
        )
        v4, v6, hit_denied, _, _ = _parse_response_answers(nx_with_cname, expected_qname="attacker.example")
        assert hit_denied is True
        assert v4 == [] and v6 == []

        proxy = DnsProxy(upstream_dns="127.0.0.1", mode="blacklist", hosts=["bad.example"])
        with patch.object(proxy, "forward", return_value=nx_with_cname):
            out = proxy._process_query(q)
        # Returned NXDOMAIN must have 0 answers (original CNAME stripped!)
        assert (out[3] & 0x0F) == 3
        assert struct.unpack("!H", out[6:8])[0] == 0

        # Negative response with >64 answers -> hit_denied=True
        nx_65 = (
            struct.pack("!6H", 0x3333, 0x8183, 1, 65, 0, 0)
            + _encode_qname("attacker.example")
            + struct.pack("!HH", 1, 1)
            + (cname_rr * 65)
        )
        assert _parse_response_answers(nx_65, expected_qname="attacker.example")[2] is True

        # Clean NXDOMAIN with 0 answers -> preserved untouched
        clean_nx = (
            struct.pack("!6H", 0x3333, 0x8183, 1, 0, 0, 0)
            + _encode_qname("attacker.example")
            + struct.pack("!HH", 1, 1)
        )
        assert _parse_response_answers(clean_nx, expected_qname="attacker.example") == ([], [], False, {}, {})
        with patch.object(proxy, "forward", return_value=clean_nx):
            assert proxy._process_query(q) == clean_nx


class TestReloadCoordinatorAckFailureRetry:
    """Regression (#272): transient ack rename failure retains pending ack without repeating firewall flush."""

    def test_ack_rename_oserror_retries_ack_only_and_newer_generation_supersedes(self, tmp_path):
        rules_file = tmp_path / "dns_rules.json"
        ack_file = tmp_path / "dns_rules.json.ack"
        proxy = DnsProxy(upstream_dns="127.0.0.1", rules_file=str(rules_file))

        flush_calls: list[int] = []
        proxy.flush_dynamic_allowlist = lambda: (flush_calls.append(1) or True)  # type: ignore[method-assign]

        # 1. Firewall flush succeeds, but os.replace fails transiently on first ack publication
        orig_replace = os.replace
        fail_once = {"fail": True}

        def _flaky_replace(src, dst):
            if fail_once["fail"] and str(dst).endswith(".ack"):
                fail_once["fail"] = False
                raise OSError("transient EXDEV/EIO")
            return orig_replace(src, dst)

        with patch("bui.core.net.dns_proxy_script.os.replace", side_effect=_flaky_replace):
            ok1 = proxy._reload_coordinator.flush_and_ack(7)
            assert ok1 is False
            assert len(flush_calls) == 1
            assert proxy._pending_flush_retry is False
            assert proxy._pending_ack_generation == 7
            assert not ack_file.exists()

            # Retry via prune_expired publishes ack WITHOUT repeating the successful firewall flush!
            proxy.prune_expired()
            assert len(flush_calls) == 1
            assert proxy._pending_flush_retry is False
            assert proxy._pending_ack_generation is None
            assert ack_file.read_text(encoding="utf-8") == "7"

        # 2. If a newer generation supersedes a failed ack before retry, newer generation wins cleanly
        with patch("bui.core.net.dns_proxy_script.os.replace", side_effect=OSError("disk hiccup")):
            assert proxy._reload_coordinator.flush_and_ack(8) is False
            assert len(flush_calls) == 2
            assert proxy._pending_flush_retry is False
            assert proxy._pending_ack_generation == 8

        assert proxy._reload_coordinator.flush_and_ack(9) is True
        assert len(flush_calls) == 3
        assert proxy._pending_flush_retry is False
        assert proxy._pending_ack_generation is None
        assert ack_file.read_text(encoding="utf-8") == "9"


class TestDnsWireParserCnameRaceAndValidation311:
    """Regressions (#311 / H-05, M-03, M-06, L-02): DNS wire parser, CNAME revocation, domain patterns, IPv4-mapped IPv6."""

    def test_embedded_dot_label_smuggling_and_invalid_label_bytes_rejected(self):
        # Craft raw wire query with 3 labels: ["attacker.tenant", "shared-zone", "example"]
        raw_labels = [b"attacker.tenant", b"shared-zone", b"example"]
        qname_wire = b"".join(bytes([len(lbl)]) + lbl for lbl in raw_labels) + b"\x00"
        header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        pkt = header + qname_wire + struct.pack("!HH", 1, 1)

        assert parse_qname(pkt, 12)[2] is False
        assert parse_query(pkt) == ("", False)

        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["tenant.shared-zone.example"],
        )
        # Proxy must reject with FORMERR (RCODE=1) and never forward upstream
        with patch.object(proxy, "forward", side_effect=AssertionError("must not forward")):
            resp = proxy._process_query(pkt)
        assert resp and (struct.unpack("!H", resp[2:4])[0] & 0x000F) == 1

        # Other disallowed punctuation in raw wire labels is also rejected
        for bad_lbl in (b"foo/bar", b"foo\\bar", b"foo*bar", b"foo:bar", b"foo bar"):
            bad_pkt = header + bytes([len(bad_lbl)]) + bad_lbl + b"\x03com\x00" + struct.pack("!HH", 1, 1)
            assert parse_qname(bad_pkt, 12)[2] is False

        # Valid RFC 1035 / SRV labels with underscores and hyphens remain accepted
        good_pkt = build_dns_query("_dmarc.sub-1.example.com")
        assert parse_query(good_pkt) == ("_dmarc.sub-1.example.com", True)

    def test_header_and_forward_compression_pointers_and_nonzero_query_counts_rejected(self):
        # 1. Pointer into 12-byte DNS header (offset 4) rejected in parse_qname
        hdr_ptr_pkt = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 0, 0, 0) + b"\x03foo\x00\x00\x01\x00\x01" + b"\xc0\x04"
        assert parse_qname(hdr_ptr_pkt, len(hdr_ptr_pkt) - 2)[2] is False

        # 2. Forward pointer (pointing ahead of current offset) rejected in parse_qname
        fwd_pkt = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 0, 0, 0) + b"\xc0\x10\x00\x00\x03foo\x00"
        assert parse_qname(fwd_pkt, 12)[2] is False

        # 3. Valid backward pointer in response (pointing to offset 12) STILL works
        resp_pkt = (
            struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
            + b"\x07example\x03com\x00"
            + struct.pack("!HH", 1, 1)
            + b"\xc0\x0c"  # points back to offset 12 ("example.com")
        )
        name, _, ok = parse_qname(resp_pkt, len(resp_pkt) - 2)
        assert ok is True and name == "example.com"

        # 4. Compression pointer inside an incoming query is rejected
        query_with_ptr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
        assert parse_query(query_with_ptr) == ("", False)

        # 5. Non-zero ancount or nscount on incoming query rejected; EDNS0 arcount=1 allowed
        q_body = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
        q_ancount = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 1, 0, 0) + q_body
        q_nscount = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 1, 0) + q_body
        edns_opt = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
        q_edns = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 1) + q_body + edns_opt
        q_edns_truncated = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 1) + q_body
        assert parse_query(q_ancount) == ("", False)
        assert parse_query(q_nscount) == ("", False)
        assert parse_query(q_edns_truncated) == ("", False)
        assert parse_query(q_edns) == ("example.com", True)

    def test_live_cname_revocation_race_blocks_newly_denied_cname_target(self, tmp_path):
        """M-03: In-flight query for a.example -> CNAME b.example must NOT insert b.example's IP
        if b.example is denied while the upstream lookup is in flight."""
        rules_file = tmp_path / "dns_rules.json"
        rules_file.write_text(
            json.dumps({
                "generation": 1,
                "mode": "whitelist",
                "ip_mode": "off",
                "hosts": ["a.example"],
                "deny_hosts": [],
                "blocked_cidrs": [],
                "allowed_cidrs": [],
            }),
            encoding="utf-8",
        )
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["a.example"],
            rules_file=str(rules_file),
            iptables_path="/sbin/iptables",
        )
        proxy.reload_rules()
        inserted: list[str] = []

        def fake_run_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if args[0] == "-A":
                inserted.append(args[3])
            return True

        proxy._run_ipt = fake_run_ipt  # type: ignore[method-assign]
        proxy._grants._run_ipt = fake_run_ipt
        proxy._rule_exists = lambda *_a, **_kw: False  # type: ignore[method-assign]
        proxy._grants._rule_exists = lambda *_a, **_kw: False
        proxy.flush_dynamic_allowlist = lambda: True  # type: ignore[method-assign]

        def _enc(name: str) -> bytes:
            return b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\x00"

        q = build_dns_query("a.example")
        # Build response: a.example CNAME b.example, b.example A 93.184.216.34
        cname_rdata = _enc("b.example")
        cname_rr = _enc("a.example") + struct.pack("!HHIH", 5, 1, 60, len(cname_rdata)) + cname_rdata
        a_rr = _enc("b.example") + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("93.184.216.34")
        resp = (
            q[0:2]
            + struct.pack("!HHHHH", 0x8180, 1, 2, 0, 0)
            + q[12:]
            + cname_rr
            + a_rr
        )

        # Simulate concurrent reload denying b.example WHILE upstream forward() is in flight!
        def _forward_with_concurrent_revoke(_query: bytes) -> bytes:
            rules_file.write_text(
                json.dumps({
                    "generation": 2,
                    "mode": "whitelist",
                    "ip_mode": "off",
                    "hosts": ["a.example"],
                    "deny_hosts": ["b.example"],
                    "blocked_cidrs": [],
                    "allowed_cidrs": [],
                }),
                encoding="utf-8",
            )
            proxy.reload_rules()
            return resp

        with patch.object(proxy, "forward", side_effect=_forward_with_concurrent_revoke):
            out = proxy._process_query(q)
        # Must fail closed (NXDOMAIN) and NEVER insert 93.184.216.34 into BUI_DNS_ALLOW!
        assert (struct.unpack("!H", out[2:4])[0] & 0x000F) == 3
        assert inserted == []

        # Also test direct allow_resolved_ips() generation mismatch with authorized_names
        assert proxy.allow_resolved_ips(
            ["93.184.216.34"],
            [],
            expected_generation=1,
            qname="a.example",
            authorized_names=frozenset({"a.example", "b.example"}),
        ) is False
        assert inserted == []

    @pytest.mark.parametrize("bad_pattern", [".evil.com", "..evil.com", "foo..bar.com", "*", "*.", "a.*.com", "*evil.com", "evil.com.."])
    def test_leading_dot_and_malformed_domain_patterns_rejected(self, bad_pattern):
        """M-06: leading-dot and malformed wildcard patterns rejected in control_server, dns_proxy, and validate_config."""
        from bui.core.model import SandboxConfig
        from bui.core.net.control_server import _validate_host
        from bui.core.profiles import ProfileValidationError, validate_config

        assert dns_proxy_script._normalize_domain_pattern(bad_pattern) == ""
        with pytest.raises(ValueError):
            _validate_host(bad_pattern)

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.hostname_hosts = [bad_pattern]
        with pytest.raises(ProfileValidationError):
            validate_config(cfg)

        cfg2 = SandboxConfig(command=["/bin/true"])
        cfg2.network.hostname_deny_hosts = [bad_pattern]
        with pytest.raises(ProfileValidationError):
            validate_config(cfg2)

    def test_ipv4_mapped_ipv6_blocked_as_non_public_and_checked_against_v4_blocklist(self):
        """L-02: ::ffff:<public-v4> is non-public and checked against IPv4 blocklists."""
        import ipaddress

        mapped_pub = ipaddress.ip_address("::ffff:93.184.216.34")
        assert dns_proxy_script._is_non_public_ip(mapped_pub) is True

        # Blocked by default (non-public)
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["example.com"],
            blocked_cidrs=["93.184.216.0/24"],
        )
        assert proxy._is_ip_blacklisted(mapped_pub) is True

        # Even if an IPv6 whitelist tries to allow ::ffff:0:0/96, IPv4 blocklist STILL blocks it!
        proxy2 = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["example.com"],
            blocked_cidrs=["93.184.216.0/24"],
            allowed_cidrs=["::ffff:0:0/96"],
        )
        assert proxy2._is_ip_blacklisted(mapped_pub) is True


class TestBatch5DnsHardening357_368_370:
    """#357, #368, #370: DNS suppression, strict query parsing/QTYPEs, exact match, lock-free reload, and BUI_DNS_DENY."""

    def test_default_route_and_ip_whitelist_suppress_recursive_dns_357(self, tmp_path):
        rules_file = tmp_path / "rules.json"
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="blacklist",
            hosts=["bad.example"],
            ip_mode="whitelist",
            rules_file=str(rules_file),
        )
        assert proxy.should_block("allowed-looking.example") is True

        proxy2 = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="off",
            ip_mode="blacklist",
            blocked_cidrs=["0.0.0.0/0"],
            rules_file=str(rules_file),
        )
        assert proxy2.should_block("any.example") is True

        # Live reload switching to split default route (0.0.0.0/1 + 128.0.0.0/1) still suppresses
        rules_file.write_text(
            json.dumps({
                "generation": 2,
                "mode": "blacklist",
                "ip_mode": "blacklist",
                "hosts": ["bad.example"],
                "deny_hosts": [],
                "blocked_cidrs": ["0.0.0.0/1", "128.0.0.0/1"],
                "allowed_cidrs": [],
            }),
            encoding="utf-8",
        )
        proxy2.reload_rules()
        assert proxy2.should_block("any.example") is True

    def test_query_arcount_and_edns0_validation_368(self):
        from bui.core.net.dns_proxy_script import parse_query_question

        base_q = build_dns_query("example.com", qtype=1)
        qname, qtype, qclass, valid = parse_query_question(base_q)
        assert (qname, qtype, qclass, valid) == ("example.com", 1, 1, True)

        # arcount=0 with trailing garbage -> rejected
        assert parse_query_question(base_q + b"\x00\x01")[3] is False

        # arcount=1 with valid EDNS0 OPT RR (root \x00, type 41, udp payload 4096, ext_rcode 0, rdlen 0)
        opt_rr = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
        q_edns = base_q[:10] + struct.pack("!H", 1) + base_q[12:] + opt_rr
        assert parse_query_question(q_edns) == ("example.com", 1, 1, True)

        # arcount=1 with trailing bytes after OPT RR -> rejected
        assert parse_query_question(q_edns + b"\xff")[3] is False

        # arcount=1 with non-OPT RR (type=16 TXT) -> rejected
        non_opt_rr = b"\x00" + struct.pack("!HHIH", 16, 1, 0, 0)
        q_non_opt = base_q[:10] + struct.pack("!H", 1) + base_q[12:] + non_opt_rr
        assert parse_query_question(q_non_opt)[3] is False

        # arcount=1 with non-root owner name on OPT -> rejected
        bad_owner_opt = b"\x01a\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
        q_bad_owner = base_q[:10] + struct.pack("!H", 1) + base_q[12:] + bad_owner_opt
        assert parse_query_question(q_bad_owner)[3] is False

        # arcount=2 -> rejected
        q_ar2 = base_q[:10] + struct.pack("!H", 2) + base_q[12:] + opt_rr + opt_rr
        assert parse_query_question(q_ar2)[3] is False

    def test_whitelist_restricts_qtypes_and_qclass_with_opt_in_368(self):
        proxy = DnsProxy(upstream_dns="127.0.0.1", mode="whitelist", hosts=["example.com"])
        called = 0

        def _fake_forward(data: bytes) -> bytes:
            nonlocal called
            called += 1
            return data[:2] + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0) + data[12:]

        proxy.forward = _fake_forward  # type: ignore[method-assign]

        # Disallowed QTYPEs (TXT=16, NULL=10, ANY=255) and QCLASS=CH (3) refused with RCODE=5 without forwarding
        for qt, qc in ((16, 1), (10, 1), (255, 1), (1, 3)):
            q = (
                struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0)
                + _encode_qname("example.com")
                + struct.pack("!HH", qt, qc)
            )
            out = proxy._process_query(q)
            assert (struct.unpack("!H", out[2:4])[0] & 0x000F) == 5
        assert called == 0

        # Standard address/service QTYPEs allowed (A=1, AAAA=28, SRV=33, SVCB=64, HTTPS=65)
        for qt in (1, 28, 33, 64, 65):
            q = build_dns_query("example.com", qtype=qt)
            out = proxy._process_query(q)
            assert (struct.unpack("!H", out[2:4])[0] & 0x000F) == 0
        assert called == 5

        # Explicit opt-in via allowed_qtypes permits TXT=16
        proxy_opt = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["example.com"],
            allowed_qtypes=[1, 28, 16],
        )
        proxy_opt.forward = _fake_forward  # type: ignore[method-assign]
        out_txt = proxy_opt._process_query(build_dns_query("example.com", qtype=16))
        assert (struct.unpack("!H", out_txt[2:4])[0] & 0x000F) == 0

    def test_exact_match_domain_pattern_368(self):
        from bui.core.net.control_server import _validate_host

        assert _normalize_domain_pattern("=Example.COM.") == "=example.com"
        assert _validate_host("=example.com") == "=example.com"
        assert matches_pattern("example.com", "=example.com") is True
        assert matches_pattern("sub.example.com", "=example.com") is False

        proxy = DnsProxy(upstream_dns="127.0.0.1", mode="whitelist", hosts=["=example.com"])
        assert proxy.should_block("example.com") is False
        assert proxy.should_block("sub.example.com") is True

        proxy_bl = DnsProxy(upstream_dns="127.0.0.1", mode="blacklist", hosts=["=example.com"])
        assert proxy_bl.should_block("example.com") is True
        assert proxy_bl.should_block("sub.example.com") is False

    def test_empty_answer_invalidated_on_mid_query_reload_368(self, tmp_path):
        rules_file = tmp_path / "rules.json"
        rules_file.write_text(
            json.dumps({"generation": 1, "mode": "blacklist", "hosts": [], "deny_hosts": []}),
            encoding="utf-8",
        )
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="blacklist",
            hosts=[],
            rules_file=str(rules_file),
        )
        q = build_dns_query("victim.example", qtype=28)
        empty_noerror = q[:2] + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0) + q[12:]

        def _forward_with_reload(_query: bytes) -> bytes:
            rules_file.write_text(
                json.dumps({"generation": 2, "mode": "blacklist", "hosts": ["victim.example"], "deny_hosts": []}),
                encoding="utf-8",
            )
            proxy.reload_rules()
            return empty_noerror

        with patch.object(proxy, "forward", side_effect=_forward_with_reload):
            out = proxy._process_query(q)
        assert (struct.unpack("!H", out[2:4])[0] & 0x000F) == 3

    def test_slow_iptables_does_not_block_concurrent_reload_ack_and_rolls_back_368(self, tmp_path):
        import threading
        import time

        rules_file = tmp_path / "rules.json"
        rules_file.write_text(
            json.dumps({
                "generation": 1,
                "mode": "whitelist",
                "ip_mode": "off",
                "hosts": ["a.example"],
                "deny_hosts": [],
                "blocked_cidrs": [],
                "allowed_cidrs": [],
            }),
            encoding="utf-8",
        )
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["a.example"],
            rules_file=str(rules_file),
            iptables_path="/sbin/iptables",
        )
        proxy.reload_rules()

        ipt_entered = threading.Event()
        release_ipt = threading.Event()
        ipt_calls: list[list[str]] = []

        def _slow_run_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            ipt_calls.append(list(args))
            if args[:2] == ["-A", "BUI_DNS_ALLOW"]:
                ipt_entered.set()
                release_ipt.wait(timeout=3.0)
            return True

        proxy._run_ipt = _slow_run_ipt  # type: ignore[method-assign]
        proxy._grants._run_ipt = _slow_run_ipt
        proxy._rule_exists = lambda *_a, **_kw: False  # type: ignore[method-assign]
        proxy._grants._rule_exists = lambda *_a, **_kw: False
        proxy._deny_rule_exists = lambda *_a, **_kw: False  # type: ignore[method-assign]

        allow_result: list[bool] = []

        def _run_allow() -> None:
            allow_result.append(
                proxy.allow_resolved_ips(
                    ["93.184.216.34"],
                    [],
                    expected_generation=1,
                    qname="a.example",
                    authorized_names=frozenset({"a.example"}),
                )
            )

        t = threading.Thread(target=_run_allow, daemon=True)
        t.start()
        assert ipt_entered.wait(timeout=2.0), "iptables -A BUI_DNS_ALLOW was never called"

        # While allow_resolved_ips is blocked inside iptables -A, reload_rules MUST complete fast (<0.5s)!
        rules_file.write_text(
            json.dumps({
                "generation": 2,
                "mode": "whitelist",
                "ip_mode": "off",
                "hosts": [],
                "deny_hosts": ["a.example"],
                "blocked_cidrs": [],
                "allowed_cidrs": [],
            }),
            encoding="utf-8",
        )
        t0 = time.monotonic()
        proxy.reload_rules()
        elapsed = time.monotonic() - t0
        assert elapsed < 0.8, f"reload_rules blocked on slow iptables ({elapsed:.2f}s)"
        ack_path = Path(f"{rules_file}.ack")
        assert ack_path.is_file() and ack_path.read_text(encoding="utf-8").strip() == "2"

        # Now let the stale iptables -A finish; post-insert check MUST fail-closed and revoke it!
        release_ipt.set()
        t.join(timeout=3.0)
        assert allow_result == [False]
        assert any(c[:2] == ["-D", "BUI_DNS_ALLOW"] and "93.184.216.34/32" in c for c in ipt_calls)

    def test_dns_deny_chain_synced_before_ack_on_block_and_cleared_on_allow_370(self, tmp_path):
        rules_file = tmp_path / "rules.json"
        ack_path = Path(f"{rules_file}.ack")
        rules_file.write_text(
            json.dumps({"generation": 1, "mode": "blacklist", "hosts": [], "deny_hosts": []}),
            encoding="utf-8",
        )
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="blacklist",
            hosts=[],
            rules_file=str(rules_file),
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
        )
        events: list[str] = []

        def _fake_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if args[:2] in (["-A", "BUI_DNS_DENY"], ["-D", "BUI_DNS_DENY"]):
                # Verify ack has NOT yet been updated to generation 2 while adding deny rules
                ack_val = ack_path.read_text(encoding="utf-8").strip() if ack_path.exists() else ""
                events.append(f"{'v6' if is_v6 else 'v4'}:{args[0]}:{args[3]}:ack={ack_val}")
            return True

        proxy._run_ipt = _fake_ipt  # type: ignore[method-assign]
        proxy._deny_rule_exists = lambda *_a, **_kw: False  # type: ignore[method-assign]

        # 1. Resolve evil.example -> 93.184.216.34 & 2001:db8::9 while allowed
        q = _make_query("evil.example")
        aaaa_rr = _encode_qname("evil.example") + struct.pack("!HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, "2001:db8::9")
        resp = _make_response("evil.example", [_make_a_rr("evil.example", "93.184.216.34"), aaaa_rr])
        with patch.object(proxy, "forward", return_value=resp):
            out = proxy._process_query(q)
        assert (out[3] & 0x0F) == 0

        # 2. Live block-host via reload_rules() -> MUST insert BUI_DNS_DENY DROP rules BEFORE writing ack=2
        rules_file.write_text(
            json.dumps({"generation": 2, "mode": "blacklist", "hosts": ["evil.example"], "deny_hosts": []}),
            encoding="utf-8",
        )
        proxy.reload_rules()
        assert ack_path.read_text(encoding="utf-8").strip() == "2"
        assert any(e.startswith("v4:-A:93.184.216.34/32:ack=") and not e.endswith("ack=2") for e in events)
        assert any(e.startswith("v6:-A:2001:db8::9/128:ack=") and not e.endswith("ack=2") for e in events)

        # 3. Live allow-host removes evil.example -> removes BUI_DNS_DENY DROP rules
        events.clear()
        rules_file.write_text(
            json.dumps({"generation": 3, "mode": "blacklist", "hosts": [], "deny_hosts": []}),
            encoding="utf-8",
        )
        assert proxy.reload_rules() is True
        assert any(e.startswith("v4:-D:93.184.216.34/32:") for e in events)
        assert any(e.startswith("v6:-D:2001:db8::9/128:") for e in events)

    @pytest.mark.parametrize("fail_v6", [False, True], ids=["ipv4", "ipv6"])
    def test_dns_deny_chain_sync_failure_withholds_ack_and_recovers_on_retry_370(
        self, tmp_path, fail_v6: bool
    ):
        """#370: Failed BUI_DNS_DENY insert/remove propagates failure, withholds ack, and retries cleanly."""
        rules_file = tmp_path / f"rules-{int(fail_v6)}.json"
        ack_path = Path(f"{rules_file}.ack")
        rules_file.write_text(
            json.dumps({"generation": 1, "mode": "blacklist", "hosts": [], "deny_hosts": []}),
            encoding="utf-8",
        )
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="blacklist",
            hosts=[],
            rules_file=str(rules_file),
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
        )
        installed_deny: dict[bool, set[str]] = {False: set(), True: set()}
        fail_op: dict[str, tuple[bool, str] | None] = {"target": None}

        def _fake_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if args[:2] == ["-F", "BUI_DNS_ALLOW"]:
                return True
            if args[:2] == ["-A", "BUI_DNS_DENY"]:
                if fail_op["target"] == (is_v6, "-A"):
                    return False
                installed_deny[is_v6].add(args[3])
                return True
            if args[:2] == ["-D", "BUI_DNS_DENY"]:
                if fail_op["target"] == (is_v6, "-D"):
                    return False
                installed_deny[is_v6].discard(args[3])
                return True
            return True

        def _fake_deny_exists(is_v6: bool, cidr: str, timeout: float | None = None) -> bool | None:
            return cidr in installed_deny[is_v6]

        proxy._run_ipt = _fake_ipt  # type: ignore[method-assign]
        proxy._deny_rule_exists = _fake_deny_exists  # type: ignore[method-assign]

        # Seed resolved history for both IPv4 & IPv6
        q = _make_query("evil.example")
        aaaa_rr = (
            _encode_qname("evil.example")
            + struct.pack("!HHIH", 28, 1, 60, 16)
            + socket.inet_pton(socket.AF_INET6, "2001:db8::9")
        )
        resp = _make_response("evil.example", [_make_a_rr("evil.example", "93.184.216.34"), aaaa_rr])
        with patch.object(proxy, "forward", return_value=resp):
            out = proxy._process_query(q)
        assert (out[3] & 0x0F) == 0

        # 1. Initial baseline ack=1 succeeds
        assert proxy.reload_rules() is True
        assert ack_path.read_text(encoding="utf-8").strip() == "1"

        # 2. Block evil.example while target family's BUI_DNS_DENY -A fails (allow-chain flush succeeds!)
        fail_op["target"] = (fail_v6, "-A")
        rules_file.write_text(
            json.dumps({"generation": 2, "mode": "blacklist", "hosts": ["evil.example"], "deny_hosts": []}),
            encoding="utf-8",
        )
        assert proxy.reload_rules() is False
        assert proxy._pending_flush_retry is True
        assert proxy._pending_ack_generation == 2
        assert ack_path.read_text(encoding="utf-8").strip() == "1"
        assert (proxy._denied_v6 if fail_v6 else proxy._denied_v4) == set()

        # 3. Firewall recovers -> retry completes BUI_DNS_DENY insertion and publishes ack=2
        fail_op["target"] = None
        proxy.prune_expired()
        assert proxy._pending_flush_retry is False
        assert proxy._pending_ack_generation is None
        assert ack_path.read_text(encoding="utf-8").strip() == "2"
        assert "93.184.216.34/32" in installed_deny[False]
        assert "2001:db8::9/128" in installed_deny[True]

        # 4. Unblock evil.example while target family's BUI_DNS_DENY -D fails -> withholds ack=3
        fail_op["target"] = (fail_v6, "-D")
        rules_file.write_text(
            json.dumps({"generation": 3, "mode": "blacklist", "hosts": [], "deny_hosts": []}),
            encoding="utf-8",
        )
        assert proxy.reload_rules() is False
        assert proxy._pending_flush_retry is True
        assert proxy._pending_ack_generation == 3
        assert ack_path.read_text(encoding="utf-8").strip() == "2"
        assert ("2001:db8::9" if fail_v6 else "93.184.216.34") in (
            proxy._denied_v6 if fail_v6 else proxy._denied_v4
        )

        # 5. Firewall recovers -> retry removes stale deny rule and publishes ack=3
        fail_op["target"] = None
        proxy.prune_expired()
        assert proxy._pending_flush_retry is False
        assert proxy._pending_ack_generation is None
        assert ack_path.read_text(encoding="utf-8").strip() == "3"
        assert installed_deny[False] == set()
        assert installed_deny[True] == set()

    def test_dns_deny_indeterminate_check_avoids_duplicates_and_delete_drains_dups_370(self):
        """#370: Indeterminate -C (None) retries without appending duplicates; -D drains duplicates."""
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="blacklist",
            hosts=["evil.example"],
            iptables_path="/sbin/iptables",
            ip6tables_path="",
        )
        proxy._resolved_history["evil.example"] = ({"93.184.216.34"}, set())

        # Multiset representing kernel BUI_DNS_DENY rules
        chain_rules: list[str] = ["93.184.216.34/32"]
        append_calls = 0

        def _fake_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            nonlocal append_calls
            if is_v6:
                return True
            if args[:2] == ["-A", "BUI_DNS_DENY"]:
                append_calls += 1
                chain_rules.append(args[3])
                return True
            if args[:2] == ["-D", "BUI_DNS_DENY"]:
                if args[3] in chain_rules:
                    chain_rules.remove(args[3])
                    return True
                return False
            return True

        check_mode = {"indeterminate": True}

        def _fake_exists(is_v6: bool, cidr: str, timeout: float | None = None) -> bool | None:
            if check_mode["indeterminate"]:
                return None
            return cidr in chain_rules

        proxy._run_ipt = _fake_ipt  # type: ignore[method-assign]
        proxy._deny_rule_exists = _fake_exists  # type: ignore[method-assign]

        # 1. Indeterminate -C (None) MUST fail retryably without appending a duplicate -A
        assert proxy._sync_dns_deny_chain() is False
        assert append_calls == 0
        assert chain_rules == ["93.184.216.34/32"]

        # 2. Once -C succeeds, sync recognizes existing rule without appending
        check_mode["indeterminate"] = False
        assert proxy._sync_dns_deny_chain() is True
        assert append_calls == 0
        assert "93.184.216.34" in proxy._denied_v4

        # 3. If kernel somehow holds duplicate DROP rules, unblock drains ALL copies
        chain_rules.append("93.184.216.34/32")
        assert len(chain_rules) == 2
        proxy.hosts = []
        assert proxy._sync_dns_deny_chain() is True
        assert chain_rules == []
        assert proxy._denied_v4 == set()

    @pytest.mark.parametrize("hook_point", ["record", "after_allow"])
    def test_recheck_blocked_request_flush_retry_bumps_epoch_and_blocks_stale_ack_370(
        self, tmp_path, hook_point: str
    ):
        """#370: Concurrent not-committed / recheck_blocked failure calls locked request_flush_retry(),
        preventing an in-flight reload_rules() from clearing pending_flush_retry or writing stale .ack."""
        import threading

        rules_file = tmp_path / f"rules-race-{hook_point}.json"
        ack_path = Path(f"{rules_file}.ack")
        rules_file.write_text(
            json.dumps({"generation": 1, "mode": "blacklist", "hosts": [], "deny_hosts": []}),
            encoding="utf-8",
        )
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="blacklist",
            hosts=[],
            rules_file=str(rules_file),
            iptables_path="/sbin/iptables",
            ip6tables_path="",
        )
        installed: set[str] = set()
        deny_fail = {"flag": False}
        flush_entered = threading.Event()
        release_flush = threading.Event()

        def _fake_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if is_v6:
                return True
            if args[:2] == ["-F", "BUI_DNS_ALLOW"]:
                # Pause mid-reload right after reload_rules synced empty deny chain
                if proxy._generation == 2:
                    flush_entered.set()
                    release_flush.wait(timeout=5.0)
                return True
            if args[:2] == ["-A", "BUI_DNS_DENY"]:
                if deny_fail["flag"]:
                    return False
                installed.add(args[3])
                return True
            if args[:2] == ["-D", "BUI_DNS_DENY"]:
                installed.discard(args[3])
                return True
            return True

        proxy._run_ipt = _fake_ipt  # type: ignore[method-assign]
        proxy._deny_rule_exists = lambda _v6, cidr, timeout=2.0: cidr in installed  # type: ignore[method-assign]

        assert proxy.reload_rules() is True
        assert ack_path.read_text(encoding="utf-8").strip() == "1"

        rules_file.write_text(
            json.dumps({"generation": 2, "mode": "blacklist", "hosts": ["evil.example"], "deny_hosts": []}),
            encoding="utf-8",
        )
        reload_result: list[bool] = []
        reload_thread = threading.Thread(target=lambda: reload_result.append(proxy.reload_rules()))
        orig_record = proxy._record_resolution_locked
        orig_allow = proxy.allow_resolved_ips

        def _racy_record(names, v4s, v6s):
            proxy._state_lock.release()
            try:
                reload_thread.start()
                assert flush_entered.wait(timeout=5.0)
                deny_fail["flag"] = True
            finally:
                proxy._state_lock.acquire()
            orig_record(names, v4s, v6s)

        def _racy_allow(*a, **kw):
            ok = orig_allow(*a, **kw)
            # Trigger reload AFTER allow_resolved_ips returns True -> hits recheck_blocked (L1884).
            # Temporarily fail -A during reload's sync too so recheck_blocked's retry is what owns it.
            deny_fail["flag"] = True
            reload_thread.start()
            assert flush_entered.wait(timeout=5.0)
            return ok

        resp = _make_response("evil.example", [_make_a_rr("evil.example", "93.184.216.34")])
        if hook_point == "record":
            cm = patch.object(proxy, "_record_resolution_locked", side_effect=_racy_record)
        else:
            cm = patch.object(proxy, "allow_resolved_ips", side_effect=_racy_allow)
        with patch.object(proxy, "forward", return_value=resp), cm:
            out = proxy._process_query(_make_query("evil.example"))
        # Query blocked on recheck -> failed _sync_dns_deny_chain -> called request_flush_retry()
        assert (out[3] & 0x0F) == 3  # NXDOMAIN
        assert proxy._pending_flush_retry is True

        # Now let the in-flight reload_rules() finish _run_attempt() — it MUST see the bumped epoch,
        # NOT clear pending_flush_retry, and NOT publish stale ack=2!
        release_flush.set()
        reload_thread.join(timeout=5.0)
        assert reload_result == [False]
        assert proxy._pending_flush_retry is True
        assert proxy._pending_ack_generation == 2
        assert ack_path.read_text(encoding="utf-8").strip() == "1"

        # Once iptables recovers, retry installs the deny rule and publishes ack=2
        deny_fail["flag"] = False
        proxy.prune_expired()
        assert proxy._pending_flush_retry is False
        assert proxy._pending_ack_generation is None
        assert ack_path.read_text(encoding="utf-8").strip() == "2"
        assert "93.184.216.34/32" in installed

    def test_concurrent_allow_ips_deduplicates_rules_rolls_back_on_fail_and_protects_reuse_417(self):
        """#417: Concurrent allow_ips installs strictly 1 rule during TTL and 0 after expiry;
        failed -A with deadline=None rolls back partial grants and returns committed_ok=False;
        drain_pending_removals never deletes a rule actively being reused by allow_ips."""
        import threading
        import time
        from bui.core.net.dns_proxy_script import GrantTable

        clock_now = [1000.0]
        chain_rules: list[str] = []  # Multiset preserving duplicate -A appends
        chain_lock = threading.Lock()
        first_append_entered = threading.Event()
        release_first_append = threading.Event()
        fail_cidr: list[str | None] = [None]

        def _fake_run_ipt(is_v6: bool, args: list[str], timeout: float | None) -> bool:
            if args[:2] == ["-A", "BUI_DNS_ALLOW"]:
                cidr = args[3]
                if cidr == fail_cidr[0]:
                    return False
                if cidr == "93.184.216.34/32" and not first_append_entered.is_set():
                    first_append_entered.set()
                    release_first_append.wait(timeout=2.0)
                with chain_lock:
                    chain_rules.append(cidr)
                return True
            if args[:2] == ["-D", "BUI_DNS_ALLOW"]:
                cidr = args[3]
                with chain_lock:
                    if cidr in chain_rules:
                        chain_rules.remove(cidr)
                        return True
                return False
            return True

        def _fake_exists(is_v6: bool, cidr: str, timeout: float | None) -> bool | None:
            with chain_lock:
                return cidr in chain_rules

        table = GrantTable(
            has_family=lambda _is_v6: True,
            run_ipt=_fake_run_ipt,
            rule_exists=_fake_exists,
            is_ip_blacklisted=lambda _ip: False,
            clock=lambda: clock_now[0],
        )

        # 1. Two concurrent threads insert the exact same IP -> strictly 1 rule during TTL, 0 after expiry
        results: list[tuple[bool, bool]] = []
        t1 = threading.Thread(
            target=lambda: results.append(table.allow_ips(["93.184.216.34"], [], v4_ttls={"93.184.216.34": 30}))
        )
        t2 = threading.Thread(
            target=lambda: results.append(table.allow_ips(["93.184.216.34"], [], v4_ttls={"93.184.216.34": 30}))
        )
        t1.start()
        assert first_append_entered.wait(timeout=2.0)
        t2.start()
        time.sleep(0.05)  # Let t2 enter per-IP slot wait
        release_first_append.set()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)
        assert results == [(True, False), (True, False)]
        assert chain_rules == ["93.184.216.34/32"]

        clock_now[0] = 1040.0
        table.prune_expired()
        assert chain_rules == []
        assert not table.allowed_v4

        # 2. Failed -A with deadline=None rolls back partial grant and returns committed_ok=False
        fail_cidr[0] = "93.184.216.2/32"
        ok_partial, need_drain = table.allow_ips(["93.184.216.1", "93.184.216.2"], [])
        assert ok_partial is False
        assert need_drain is True
        assert "93.184.216.1" not in table.allowed_v4
        assert (False, "93.184.216.1") in table.pending_removals
        assert (False, "93.184.216.2") in table.pending_removals
        fail_cidr[0] = None
        table.drain_pending_removals()
        assert chain_rules == []

        # 3. was_pending reuse cannot be deleted concurrently by drain_pending_removals()
        chain_rules.append("93.184.216.5/32")
        table.grant_seq += 1
        table.pending_removals[(False, "93.184.216.5")] = table.grant_seq
        reuse_entered = threading.Event()
        release_reuse = threading.Event()
        orig_exists = table._rule_exists

        def _racy_exists(is_v6: bool, cidr: str, timeout: float | None) -> bool | None:
            if cidr == "93.184.216.5/32":
                reuse_entered.set()
                release_reuse.wait(timeout=2.0)
            return orig_exists(is_v6, cidr, timeout)

        table._rule_exists = _racy_exists  # type: ignore[method-assign]
        reuse_res: list[tuple[bool, bool]] = []
        t_reuse = threading.Thread(target=lambda: reuse_res.append(table.allow_ips(["93.184.216.5"], [])))
        t_reuse.start()
        assert reuse_entered.wait(timeout=2.0)
        # Concurrent drain MUST skip the in-flight IP instead of deleting the reused rule!
        table.drain_pending_removals()
        assert "93.184.216.5/32" in chain_rules
        release_reuse.set()
        t_reuse.join(timeout=2.0)
        assert reuse_res == [(True, False)]
        assert "93.184.216.5" in table.allowed_v4
        assert chain_rules == ["93.184.216.5/32"]

    def test_tcp_worker_50ms_deadline_holds_across_grant_lock_revoke_and_deny_sync_418(self):
        """#418: handle_tcp_client(total_timeout=0.05) stays strictly within budget when:
        (1) GrantTable.lock is held or prune_expired runs slow iptables,
        (2) post-insert revoke_ips faces slow -D, and
        (3) recheck_blocked / not-committed faces slow BUI_DNS_DENY -A."""
        import threading
        import time

        def _run_tcp_query(proxy: DnsProxy, qname: str, *, total_timeout: float = 0.05) -> tuple[float, bytes]:
            c_sock, s_sock = socket.socketpair()
            try:
                q = _make_query(qname)
                c_sock.sendall(struct.pack("!H", len(q)) + q)
                assert proxy._tcp_inflight_sem.acquire(blocking=False)
                t0 = time.monotonic()
                proxy.handle_tcp_client(s_sock, total_timeout=total_timeout)
                elapsed = time.monotonic() - t0
                # Confirm semaphore was released cleanly
                assert proxy._tcp_inflight_sem.acquire(blocking=False)
                proxy._tcp_inflight_sem.release()
                c_sock.settimeout(0.2)
                try:
                    reply = c_sock.recv(4096)
                except OSError:
                    reply = b""
                return elapsed, reply
            finally:
                c_sock.close()

        # 1. Held GrantTable.lock (300ms) + slow prune_expired delete_rule (300ms) do NOT stall 50ms TCP worker
        p1 = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["ok.example"],
            iptables_path="/sbin/iptables",
            ip6tables_path="",
        )
        p1._run_ipt = lambda *_a, **_kw: True  # type: ignore[method-assign]
        p1._rule_exists = lambda *_a, **_kw: False  # type: ignore[method-assign]
        resp1 = _make_response("ok.example", [_make_a_rr("ok.example", "93.184.216.10")])

        # 1a. GrantTable.lock held for 300ms right after iptables -A succeeds -> worker must NOT block!
        lock_held = threading.Event()
        release_lock = threading.Event()

        def _hold_lock() -> None:
            with p1._grants.lock:
                lock_held.set()
                release_lock.wait(timeout=1.0)

        holder = threading.Thread(target=_hold_lock, daemon=True)
        orig_run1 = p1._grants._run_ipt

        def _run_then_contend(is_v6, args, timeout):
            ok = orig_run1(is_v6, args, timeout)
            if args[:2] == ["-A", "BUI_DNS_ALLOW"] and not lock_held.is_set():
                holder.start()
                lock_held.wait(timeout=1.0)
            return ok

        p1._grants._run_ipt = _run_then_contend  # type: ignore[method-assign]
        try:
            with patch.object(p1, "forward_tcp", return_value=resp1):
                elapsed1, _ = _run_tcp_query(p1, "ok.example", total_timeout=0.05)
            assert elapsed1 < 0.18, f"TCP worker stalled on GrantTable.lock ({elapsed1:.3f}s)"
        finally:
            release_lock.set()
            if holder.is_alive():
                holder.join(timeout=1.0)

        # 1b. prune_expired running slow 300ms delete_rule MUST NOT hold GrantTable.lock
        p1._grants._run_ipt = lambda _v6, args, timeout=None: (time.sleep(0.30) if args[:2] == ["-D", "BUI_DNS_ALLOW"] else None, True)[1]  # type: ignore[method-assign]
        p1._grants.allowed_v4["93.184.216.99"] = 1.0
        prune_t = threading.Thread(target=p1.prune_expired, daemon=True)
        prune_t.start()
        time.sleep(0.03)
        t_acq = time.monotonic()
        assert p1._grants.lock.acquire(timeout=0.10), "prune_expired held GrantTable.lock across iptables -D!"
        p1._grants.lock.release()
        assert (time.monotonic() - t_acq) < 0.10
        prune_t.join(timeout=1.0)

        # 2. Slow revoke_ips (-D taking 350ms) on post-insert reload MUST NOT stall 50ms TCP worker
        p2 = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="whitelist",
            hosts=["ok.example"],
            iptables_path="/sbin/iptables",
            ip6tables_path="",
        )
        revoked_evt = threading.Event()

        def _fake_ipt2(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if args[:2] == ["-A", "BUI_DNS_ALLOW"]:
                # Mid-insert reload removes ok.example from whitelist -> forces post-insert revoke
                with p2._state_lock:
                    p2.hosts = []
                    p2._generation += 1
                return True
            if args[:2] == ["-D", "BUI_DNS_ALLOW"]:
                time.sleep(0.35)
                revoked_evt.set()
                return True
            return True

        p2._run_ipt = _fake_ipt2  # type: ignore[method-assign]
        p2._rule_exists = lambda *_a, **_kw: False  # type: ignore[method-assign]
        p2._deny_rule_exists = lambda *_a, **_kw: False  # type: ignore[method-assign]
        resp2 = _make_response("ok.example", [_make_a_rr("ok.example", "93.184.216.20")])
        with patch.object(p2, "forward_tcp", return_value=resp2):
            elapsed2, _ = _run_tcp_query(p2, "ok.example", total_timeout=0.05)
        assert elapsed2 < 0.18, f"TCP worker stalled on synchronous revoke_ips ({elapsed2:.3f}s)"
        assert revoked_evt.wait(timeout=2.0), "Background async revoke never drained the revoked rule"

        # 3. Slow BUI_DNS_DENY -A (350ms) on recheck_blocked MUST NOT stall 50ms TCP worker
        p3 = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="blacklist",
            hosts=[],
            iptables_path="/sbin/iptables",
            ip6tables_path="",
        )
        deny_installed_evt = threading.Event()

        def _fake_ipt3(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if args[:2] == ["-A", "BUI_DNS_DENY"]:
                time.sleep(0.35)
                deny_installed_evt.set()
                return True
            return True

        p3._run_ipt = _fake_ipt3  # type: ignore[method-assign]
        p3._deny_rule_exists = lambda *_a, **_kw: False  # type: ignore[method-assign]
        orig_allow3 = p3.allow_resolved_ips

        def _reload_after_allow(*a, **kw):
            ok = orig_allow3(*a, **kw)
            with p3._state_lock:
                p3.hosts = ["evil.example"]
                p3._generation += 1
            return ok

        resp3 = _make_response("evil.example", [_make_a_rr("evil.example", "93.184.216.30")])
        with (
            patch.object(p3, "forward_tcp", return_value=resp3),
            patch.object(p3, "allow_resolved_ips", side_effect=_reload_after_allow),
        ):
            elapsed3, _ = _run_tcp_query(p3, "evil.example", total_timeout=0.05)
        assert elapsed3 < 0.18, f"TCP worker stalled on synchronous _sync_dns_deny_chain ({elapsed3:.3f}s)"
        assert deny_installed_evt.wait(timeout=2.0), "Background async deny sync never installed BUI_DNS_DENY rule"

    def test_deadline_query_reload_race_publishes_ack_promptly_and_serializes_deny_sync_370(
        self, tmp_path
    ):
        """#370/#418: (1) deadline-bounded _process_query racing with reload_rules publishes .ack
        promptly via async retry_pending_flush() without waiting for expiry_interval;
        (2) serialized + generation-checked _sync_dns_deny_chain prevents stale async block->unblock
        snapshots from re-adding a DROP rule or stranding the newer ack."""
        import threading
        import time

        from helpers.dns import wait_for

        rules_file = tmp_path / "rules-async-370.json"
        ack_path = Path(f"{rules_file}.ack")
        rules_file.write_text(
            json.dumps({"generation": 1, "mode": "blacklist", "hosts": [], "deny_hosts": []}),
            encoding="utf-8",
        )
        proxy = DnsProxy(
            upstream_dns="127.0.0.1",
            mode="blacklist",
            hosts=[],
            rules_file=str(rules_file),
            iptables_path="/sbin/iptables",
            ip6tables_path="",
            expiry_interval=60.0,
        )
        chain_lock = threading.Lock()
        deny_rules: list[str] = []
        flush_entered = threading.Event()
        release_flush = threading.Event()

        def _fake_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if is_v6:
                return True
            if args[:2] == ["-F", "BUI_DNS_ALLOW"]:
                if proxy._generation == 2 and not flush_entered.is_set():
                    flush_entered.set()
                    release_flush.wait(timeout=5.0)
                return True
            with chain_lock:
                if args[:2] == ["-A", "BUI_DNS_DENY"]:
                    deny_rules.append(args[3])
                    return True
                if args[:2] == ["-D", "BUI_DNS_DENY"]:
                    if args[3] in deny_rules:
                        deny_rules.remove(args[3])
                        return True
                    return False
            return True

        def _fake_deny_exists(is_v6: bool, cidr: str, timeout: float | None = None) -> bool:
            with chain_lock:
                return cidr in deny_rules

        proxy._run_ipt = _fake_ipt  # type: ignore[method-assign]
        proxy._deny_rule_exists = _fake_deny_exists  # type: ignore[method-assign]
        assert proxy.reload_rules() is True
        assert ack_path.read_text(encoding="utf-8").strip() == "1"

        # 1. Production deadline-bounded query racing with gen=2 block-host reload
        rules_file.write_text(
            json.dumps({"generation": 2, "mode": "blacklist", "hosts": ["evil.example"], "deny_hosts": []}),
            encoding="utf-8",
        )
        reload_res: list[bool] = []
        reload_t = threading.Thread(target=lambda: reload_res.append(proxy.reload_rules()))
        orig_record = proxy._record_resolution_locked

        def _racy_record(names, v4s, v6s):
            proxy._state_lock.release()
            try:
                reload_t.start()
                assert flush_entered.wait(timeout=5.0)
            finally:
                proxy._state_lock.acquire()
            orig_record(names, v4s, v6s)

        resp = _make_response("evil.example", [_make_a_rr("evil.example", "93.184.216.34")])
        t0 = time.monotonic()
        with (
            patch.object(proxy, "forward", return_value=resp),
            patch.object(proxy, "_record_resolution_locked", side_effect=_racy_record),
        ):
            out = proxy._process_query(_make_query("evil.example"), deadline=t0 + 5.0)
        assert (out[3] & 0x0F) == 3  # NXDOMAIN
        release_flush.set()
        reload_t.join(timeout=5.0)

        # Without calling prune_expired() or waiting for expiry_interval=60s, async worker
        # MUST finish retry_pending_flush(), install the DROP rule, and publish ack=2 promptly!
        assert wait_for(
            lambda: ack_path.read_text(encoding="utf-8").strip() == "2",
            timeout=1.5,
        ), "async worker did not publish rules.json.ack=2 promptly"
        assert (time.monotonic() - t0) < 1.5
        assert "93.184.216.34/32" in deny_rules
        assert proxy._pending_flush_retry is False
        assert proxy._pending_ack_generation is None

        # 2. Fast block (gen=2) -> unblock (gen=3) race: stale async _sync_dns_deny_chain(gen=2)
        # MUST NOT leave a stale DROP rule or clobber gen=3's ack.
        deny_rules.clear()
        proxy._denied_v4.clear()
        gen2_add_entered = threading.Event()
        release_gen2_add = threading.Event()

        def _racy_ipt_unblock(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if is_v6:
                return True
            if args[:2] == ["-A", "BUI_DNS_DENY"] and args[3] == "93.184.216.34/32":
                gen2_add_entered.set()
                release_gen2_add.wait(timeout=5.0)
                with chain_lock:
                    deny_rules.append(args[3])
                return True
            if args[:2] == ["-D", "BUI_DNS_DENY"]:
                with chain_lock:
                    if args[3] in deny_rules:
                        deny_rules.remove(args[3])
                        return True
                return False
            return True

        proxy._run_ipt = _racy_ipt_unblock  # type: ignore[method-assign]
        stale_sync_res: list[bool] = []
        stale_t = threading.Thread(target=lambda: stale_sync_res.append(proxy._sync_dns_deny_chain()))
        stale_t.start()
        assert gen2_add_entered.wait(timeout=2.0)

        # While stale gen=2 sync is mid-`-A`, fast unblock reload moves to gen=3
        rules_file.write_text(
            json.dumps({"generation": 3, "mode": "blacklist", "hosts": [], "deny_hosts": []}),
            encoding="utf-8",
        )
        unblock_res: list[bool] = []
        unblock_t = threading.Thread(target=lambda: unblock_res.append(proxy.reload_rules()))
        unblock_t.start()
        assert wait_for(lambda: proxy._generation == 3, timeout=2.0), "reload_rules did not advance to gen 3"

        release_gen2_add.set()
        stale_t.join(timeout=5.0)
        unblock_t.join(timeout=5.0)
        assert stale_sync_res == [False]
        assert unblock_res == [True]
        assert deny_rules == []
        assert proxy._denied_v4 == set()
        assert ack_path.read_text(encoding="utf-8").strip() == "3"

    def test_allow_ips_slot_rollback_duplicate_drain_lru_eviction_and_ttl_refresh_417(self):
        """#417: (1) timeout/failure records pending removal before releasing slot_ev and
        waking waiters reconcile _deferred_rollbacks -> 0 duplicate rules; (2) delete_rule()
        drains duplicate kernel rules via bounded -D/-C; (3) LRU eviction is slot-guarded;
        (4) expired_to_delete re-checks refreshed TTL before deleting."""
        import threading
        from bui.core.net.dns_proxy_script import GrantTable

        chain_lock = threading.Lock()
        chain_rules: list[str] = []
        clock_now = [1000.0]

        def _fake_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            with chain_lock:
                if args[:2] == ["-A", "BUI_DNS_ALLOW"]:
                    chain_rules.append(args[3])
                    return True
                if args[:2] == ["-D", "BUI_DNS_ALLOW"]:
                    if args[3] in chain_rules:
                        chain_rules.remove(args[3])
                        return True
                    return False
                if args[:2] == ["-F", "BUI_DNS_ALLOW"]:
                    chain_rules.clear()
                    return True
            return True

        def _fake_exists(is_v6: bool, cidr: str, timeout: float | None = None) -> bool | None:
            with chain_lock:
                return cidr in chain_rules

        table = GrantTable(
            has_family=lambda is_v6: not is_v6,
            run_ipt=_fake_ipt,
            rule_exists=_fake_exists,
            is_ip_blacklisted=lambda _ip: False,
            clock=lambda: clock_now[0],
            max_entries=2,
        )

        # 1. Timeout after -A queues rollback via _deferred_rollbacks BEFORE releasing slot_ev;
        # waking Thread B reconciles _deferred_rollbacks, sees was_pending=True, and reuses rule #1.
        a_in_add = threading.Event()
        release_a_add = threading.Event()
        orig_ipt = table._run_ipt

        def _racy_timeout_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            ok = orig_ipt(is_v6, args, timeout)
            if args[:2] == ["-A", "BUI_DNS_ALLOW"] and args[3] == "93.184.216.40/32" and not a_in_add.is_set():
                a_in_add.set()
                release_a_add.wait(timeout=2.0)
                # Expire Thread A's deadline (1001.0) right as -A completes so lock acquire fails
                # and Thread A must defer rollback via _deferred_rollbacks before releasing slot_ev.
                clock_now[0] = 1002.0
            return ok

        table._run_ipt = _racy_timeout_ipt  # type: ignore[method-assign]
        res_a: list[tuple[bool, bool]] = []
        res_b: list[tuple[bool, bool]] = []
        ta = threading.Thread(
            target=lambda: res_a.append(
                table.allow_ips(["93.184.216.40"], [], now=1000.0, deadline=1001.0)
            )
        )
        tb = threading.Thread(
            target=lambda: res_b.append(
                table.allow_ips(["93.184.216.40"], [], now=1002.0, deadline=1010.0)
            )
        )
        ta.start()
        assert a_in_add.wait(timeout=2.0)
        tb.start()
        # Wait until Thread B is queued behind Thread A's slot_ev
        slot_key = (False, "93.184.216.40")
        assert slot_key in table._inflight_ops
        release_a_add.set()
        ta.join(timeout=2.0)
        tb.join(timeout=2.0)
        assert res_a == [(False, True)]
        assert res_b == [(True, False)]
        assert chain_rules == ["93.184.216.40/32"]
        # Pending drain MUST NOT clobber Thread B's newer grant!
        table.drain_pending_removals()
        assert chain_rules == ["93.184.216.40/32"]
        assert "93.184.216.40" in table.allowed_v4
        # After TTL expiry, 0 rules remain!
        clock_now[0] = 1400.0
        table.prune_expired()
        assert chain_rules == []
        assert not table.allowed_v4

        # 1b. Failed -A (rule may still have been inserted before timeout/error) records
        # pending_removals under self.lock BEFORE releasing slot_ev so waking Thread B reuses rule #1.
        b_in_add = threading.Event()
        release_b_add = threading.Event()

        def _racy_fail_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if args[:2] == ["-A", "BUI_DNS_ALLOW"] and args[3] == "93.184.216.43/32" and not b_in_add.is_set():
                # Rule is actually added in kernel, then iptables returns failure/timeout
                orig_ipt(is_v6, args, timeout)
                b_in_add.set()
                release_b_add.wait(timeout=2.0)
                return False
            return orig_ipt(is_v6, args, timeout)

        table._run_ipt = _racy_fail_ipt  # type: ignore[method-assign]
        res_fa: list[tuple[bool, bool]] = []
        res_fb: list[tuple[bool, bool]] = []
        tfa = threading.Thread(
            target=lambda: res_fa.append(table.allow_ips(["93.184.216.43"], [], now=1400.0))
        )
        tfb = threading.Thread(
            target=lambda: res_fb.append(table.allow_ips(["93.184.216.43"], [], now=1400.0))
        )
        tfa.start()
        assert b_in_add.wait(timeout=2.0)
        tfb.start()
        release_b_add.set()
        tfa.join(timeout=2.0)
        tfb.join(timeout=2.0)
        assert res_fa == [(False, True)]
        assert res_fb == [(True, False)]
        assert chain_rules == ["93.184.216.43/32"]
        table.drain_pending_removals()
        assert chain_rules == ["93.184.216.43/32"]
        clock_now[0] = 1800.0
        table.prune_expired()
        assert chain_rules == []

        # 2. delete_rule() drains duplicate rules via bounded -D/-C loop and fails closed on None
        table._run_ipt = orig_ipt  # type: ignore[method-assign]
        chain_rules.extend(["93.184.216.41/32", "93.184.216.41/32"])
        assert table.delete_rule(False, "93.184.216.41") is True
        assert chain_rules == []
        chain_rules.append("93.184.216.42/32")
        table._rule_exists = lambda *_a, **_kw: None  # type: ignore[method-assign]
        assert table.delete_rule(False, "93.184.216.42") is False
        table._rule_exists = _fake_exists  # type: ignore[method-assign]
        chain_rules.clear()

        # 3. Guarded LRU eviction race: evicting old_ip holds old_ip's slot_ev so concurrent
        # allow_ips([old_ip]) cannot append a duplicate while -D is in flight.
        clock_now[0] = 2000.0
        table._max_entries = 1
        assert table.allow_ips(["93.184.216.50"], [], now=2000.0) == (True, False)
        evict_entered = threading.Event()
        release_evict = threading.Event()

        def _racy_evict_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if args[:2] == ["-D", "BUI_DNS_ALLOW"] and args[3] == "93.184.216.50/32" and not evict_entered.is_set():
                evict_entered.set()
                release_evict.wait(timeout=2.0)
            return orig_ipt(is_v6, args, timeout)

        table._run_ipt = _racy_evict_ipt  # type: ignore[method-assign]
        evict_res: list[tuple[bool, bool]] = []
        readd_res: list[tuple[bool, bool]] = []
        t_ev = threading.Thread(target=lambda: evict_res.append(table.allow_ips(["93.184.216.51"], [], now=2000.0)))
        t_ev.start()
        assert evict_entered.wait(timeout=2.0)
        t_re = threading.Thread(target=lambda: readd_res.append(table.allow_ips(["93.184.216.50"], [], now=2000.0)))
        t_re.start()
        # While eviction holds slot_ev, 93.184.216.50 MUST still appear at most once in chain_rules
        with chain_lock:
            assert chain_rules.count("93.184.216.50/32") == 1
        release_evict.set()
        t_ev.join(timeout=2.0)
        t_re.join(timeout=2.0)
        assert evict_res == [(True, False)]
        assert readd_res == [(True, False)]
        assert chain_rules.count("93.184.216.50/32") == 1
        clock_now[0] = 2400.0
        table.prune_expired()
        assert chain_rules == []

        # 4. expired_to_delete in allow_ips() re-checks refreshed TTL before deleting kernel rule
        table._run_ipt = orig_ipt  # type: ignore[method-assign]
        table._max_entries = 10
        clock_now[0] = 3000.0
        assert table.allow_ips(["93.184.216.60"], [], v4_ttls={"93.184.216.60": 10}, now=3000.0) == (True, False)
        # Advance clock past expiry (3010.0)
        clock_now[0] = 3020.0
        scan_done = {"n": 0}
        orig_del = table.delete_rule

        def _fail_if_deleted(is_v6: bool, ip: str, *, timeout: float | None = None) -> bool:
            if ip == "93.184.216.60":
                raise AssertionError("allow_ips deleted a concurrently refreshed live IP rule!")
            return orig_del(is_v6, ip, timeout=timeout)

        # First put old_ip expired in cache, then intercept first lock release after collecting expired_to_delete
        class _RefreshHookLock:
            def __init__(self, real_lock: threading.Lock) -> None:
                self._real = real_lock

            def acquire(self, *a, **kw):
                return self._real.acquire(*a, **kw)

            def release(self):
                scan_done["n"] += 1
                if scan_done["n"] == 1:
                    # Simulate concurrent refresh right after initial scan released lock
                    table.allowed_v4["93.184.216.60"] = 3200.0
                return self._real.release()

            def __enter__(self):
                self._real.acquire()
                return self

            def __exit__(self, *a):
                self._real.release()

        real_lock = table.lock
        table.lock = _RefreshHookLock(real_lock)  # type: ignore[assignment]
        table.delete_rule = _fail_if_deleted  # type: ignore[method-assign]
        try:
            assert table.allow_ips(["93.184.216.61"], [], now=3020.0) == (True, False)
        finally:
            table.lock = real_lock
            table.delete_rule = orig_del  # type: ignore[method-assign]
        assert "93.184.216.60/32" in chain_rules
        assert table.allowed_v4["93.184.216.60"] == 3200.0

    def test_async_revoke_drain_needed_and_stale_inflight_pruning_418(self):
        """#418: (1) revoke_ips_async() arriving while drain worker is active sets _drain_needed
        so IP2 is drained immediately without waiting for prune_expired();
        (2) stale set-Event entries in _inflight_ops are pruned by prune_expired() and flush()."""
        import threading
        from bui.core.net.dns_proxy_script import GrantTable
        from helpers.dns import wait_for

        chain_lock = threading.Lock()
        chain_rules: list[str] = ["93.184.216.71/32", "93.184.216.72/32"]
        ip1_entered = threading.Event()
        release_ip1 = threading.Event()

        def _fake_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if args[:2] == ["-D", "BUI_DNS_ALLOW"]:
                if args[3] == "93.184.216.71/32" and not ip1_entered.is_set():
                    ip1_entered.set()
                    release_ip1.wait(timeout=3.0)
                with chain_lock:
                    if args[3] in chain_rules:
                        chain_rules.remove(args[3])
                        return True
                return False
            if args[:2] == ["-F", "BUI_DNS_ALLOW"]:
                with chain_lock:
                    chain_rules.clear()
                return True
            return True

        def _fake_exists(is_v6: bool, cidr: str, timeout: float | None = None) -> bool:
            with chain_lock:
                return cidr in chain_rules

        table = GrantTable(
            has_family=lambda is_v6: not is_v6,
            run_ipt=_fake_ipt,
            rule_exists=_fake_exists,
            is_ip_blacklisted=lambda _ip: False,
        )
        table.allowed_v4["93.184.216.71"] = 9999999999.0
        table.allowed_v4["93.184.216.72"] = 9999999999.0

        # Trigger async drain for IP1, wait until worker is mid-delete on IP1
        table.revoke_ips_async(["93.184.216.71"], [])
        assert ip1_entered.wait(timeout=2.0)

        # While worker is active past its snapshot, revoke IP2 asynchronously
        table.revoke_ips_async(["93.184.216.72"], [])
        release_ip1.set()

        # Worker MUST loop on _drain_needed and drain IP2 immediately without prune_expired()!
        assert wait_for(
            lambda: "93.184.216.72/32" not in chain_rules and not table.pending_removals,
            timeout=1.5,
        ), "drain worker did not re-run via _drain_needed for concurrent revoke_ips_async"
        assert chain_rules == []

        # 2. Stale set-Event entries in _inflight_ops are pruned by prune_expired() and flush(),
        # while active (unset) Event entries are preserved.
        stale_ev1 = threading.Event()
        stale_ev1.set()
        active_ev = threading.Event()
        table._inflight_ops[(False, "93.184.216.80")] = stale_ev1
        table._inflight_ops[(False, "93.184.216.81")] = active_ev
        table.prune_expired()
        assert (False, "93.184.216.80") not in table._inflight_ops
        assert table._inflight_ops.get((False, "93.184.216.81")) is active_ev

        stale_ev2 = threading.Event()
        stale_ev2.set()
        table._inflight_ops[(False, "93.184.216.82")] = stale_ev2
        assert table.flush() is True
        assert (False, "93.184.216.82") not in table._inflight_ops
        assert table._inflight_ops.get((False, "93.184.216.81")) is active_ev

    def test_flush_preserves_inflight_timeout_rollback_and_revoke_skips_regranted_ip_417(self):
        """#417 (pass 3): (1) flush() must not pop pending_removals for IPs that were in-flight
        at flush start when a post-flush -A times out; (2) revoke_ips() must skip deleting an IP
        concurrently re-granted with a newer grant_seq."""
        import threading
        from bui.core.net.dns_proxy_script import GrantTable

        chain_lock = threading.Lock()
        chain_rules: list[str] = []
        clock_now = [1000.0]

        def _base_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            with chain_lock:
                if args[:2] == ["-A", "BUI_DNS_ALLOW"]:
                    chain_rules.append(args[3])
                    return True
                if args[:2] == ["-D", "BUI_DNS_ALLOW"]:
                    if args[3] in chain_rules:
                        chain_rules.remove(args[3])
                        return True
                    return False
                if args[:2] == ["-F", "BUI_DNS_ALLOW"]:
                    if not is_v6:
                        chain_rules.clear()
                    return True
            return True

        def _fake_exists(is_v6: bool, cidr: str, timeout: float | None = None) -> bool:
            with chain_lock:
                return cidr in chain_rules

        # 1. Exact allow_ips() timeout + concurrent flush() interleaving
        a_before_add = threading.Event()
        release_a_add = threading.Event()
        flush_v4_done = threading.Event()
        release_flush_v6 = threading.Event()

        def _racy_flush_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if not is_v6 and args[:2] == ["-A", "BUI_DNS_ALLOW"] and args[3] == "93.184.216.91/32":
                a_before_add.set()
                release_a_add.wait(timeout=3.0)
                ok = _base_ipt(is_v6, args, timeout)
                # Expire Thread A's deadline so post--A lock acquisition fails & defers rollback
                clock_now[0] = 1005.0
                return ok
            if args[:2] == ["-F", "BUI_DNS_ALLOW"]:
                ok = _base_ipt(is_v6, args, timeout)
                if not is_v6:
                    flush_v4_done.set()
                else:
                    release_flush_v6.wait(timeout=3.0)
                return ok
            return _base_ipt(is_v6, args, timeout)

        table = GrantTable(
            has_family=lambda _is_v6: True,
            run_ipt=_racy_flush_ipt,
            rule_exists=_fake_exists,
            is_ip_blacklisted=lambda _ip: False,
            clock=lambda: clock_now[0],
        )

        res_a: list[tuple[bool, bool]] = []
        res_f: list[bool] = []
        ta = threading.Thread(
            target=lambda: res_a.append(
                table.allow_ips(["93.184.216.91"], [], now=1000.0, deadline=1001.0)
            )
        )
        ta.start()
        assert a_before_add.wait(timeout=2.0)

        tf = threading.Thread(target=lambda: res_f.append(table.flush()))
        tf.start()
        assert flush_v4_done.wait(timeout=2.0)

        # Now Thread A inserts IPv4 rule AFTER IPv4 -F, times out, queues deferred rollback
        release_a_add.set()
        ta.join(timeout=3.0)
        assert res_a == [(False, True)]
        assert chain_rules == ["93.184.216.91/32"]

        # Reconcile deferred rollback into pending_removals BEFORE flush() acquires final lock
        with table.lock:
            table._apply_deferred_queues_locked()
        assert (False, "93.184.216.91") in table.pending_removals

        # Let flush() finish — it MUST keep pending_removals[(False, ip)] intact!
        release_flush_v6.set()
        tf.join(timeout=3.0)
        assert res_f == [True]
        assert (False, "93.184.216.91") in table.pending_removals

        # Draining pending_removals removes the post-flush orphaned rule cleanly
        table.drain_pending_removals()
        assert chain_rules == []
        assert not table.pending_removals

        # 2. revoke_ips() skips deleting an IP concurrently re-granted with newer grant_seq
        table._run_ipt = _base_ipt  # type: ignore[method-assign]
        clock_now[0] = 2000.0
        assert table.allow_ips(["93.184.216.92"], [], now=2000.0) == (True, False)
        assert chain_rules == ["93.184.216.92/32"]

        orig_has_family = table._has_family
        regranted = {"done": False}

        def _regrant_between_revoke_phases(is_v6: bool) -> bool:
            # Fires right between revoke_ips()'s initial lock release and its per-IP slot claim
            if not is_v6 and not regranted["done"]:
                regranted["done"] = True
                assert table.allow_ips(["93.184.216.92"], [], now=2000.0) == (True, False)
            return orig_has_family(is_v6)

        table._has_family = _regrant_between_revoke_phases  # type: ignore[method-assign]
        try:
            table.revoke_ips(["93.184.216.92"], [])
        finally:
            table._has_family = orig_has_family  # type: ignore[method-assign]

        assert regranted["done"] is True
        assert "93.184.216.92" in table.allowed_v4
        assert chain_rules == ["93.184.216.92/32"]
        assert (False, "93.184.216.92") not in table.pending_removals

    def test_expired_cache_entry_after_indeterminate_prune_reprobes_kernel_rule_417(self):
        """#417 (pass 4): If prune_expired() runs -D then gets indeterminate -C (None), the
        expired cache entry must NOT be blindly revived on a deadline-bounded allow_ips();
        allow_ips() must probe -C and re-add if missing, reuse if still present (0 duplicates),
        and fail closed if -C is still None."""
        from bui.core.net.dns_proxy_script import GrantTable

        chain_rules: list[str] = []
        clock_now = [1000.0]
        exists_override: list[bool | None | str] = ["auto"]
        fail_delete = [False]

        def _fake_ipt(is_v6: bool, args: list[str], timeout: float | None = None) -> bool:
            if args[:2] == ["-A", "BUI_DNS_ALLOW"]:
                chain_rules.append(args[3])
                return True
            if args[:2] == ["-D", "BUI_DNS_ALLOW"]:
                if fail_delete[0]:
                    return False
                if args[3] in chain_rules:
                    chain_rules.remove(args[3])
                    return True
                return False
            return True

        def _fake_exists(is_v6: bool, cidr: str, timeout: float | None = None) -> bool | None:
            if exists_override[0] != "auto":
                return exists_override[0]  # type: ignore[return-value]
            return cidr in chain_rules

        table = GrantTable(
            has_family=lambda is_v6: not is_v6,
            run_ipt=_fake_ipt,
            rule_exists=_fake_exists,
            is_ip_blacklisted=lambda _ip: False,
            clock=lambda: clock_now[0],
        )

        # Case 1: -D deletes rule, -C returns None -> expired entry stays in cache ->
        # next production allow_ips(..., deadline=...) MUST re-probe (-C -> False) and re-add via -A!
        assert table.allow_ips(["93.184.216.95"], [], v4_ttls={"93.184.216.95": 30}, now=1000.0) == (True, False)
        assert chain_rules == ["93.184.216.95/32"]

        clock_now[0] = 1040.0
        exists_override[0] = None
        table.prune_expired()
        assert chain_rules == []
        assert "93.184.216.95" in table.allowed_v4  # retained because -C was indeterminate

        exists_override[0] = "auto"
        assert table.allow_ips(
            ["93.184.216.95"], [], v4_ttls={"93.184.216.95": 60}, now=1040.0, deadline=1045.0
        ) == (True, False)
        assert chain_rules == ["93.184.216.95/32"]
        assert table.allowed_v4["93.184.216.95"] == 1100.0

        # Case 2: -D failed (rule STILL in kernel), -C returns None -> expired entry stays in cache ->
        # next allow_ips(..., deadline=...) probes (-C -> True) and reuses WITHOUT duplicating!
        clock_now[0] = 1120.0
        fail_delete[0] = True
        exists_override[0] = None
        table.prune_expired()
        assert chain_rules == ["93.184.216.95/32"]
        assert "93.184.216.95" in table.allowed_v4

        fail_delete[0] = False
        exists_override[0] = "auto"
        assert table.allow_ips(
            ["93.184.216.95"], [], v4_ttls={"93.184.216.95": 60}, now=1120.0, deadline=1125.0
        ) == (True, False)
        assert chain_rules == ["93.184.216.95/32"]  # 0 duplicates!

        # Case 3: If follow-up -C is still None, fail closed without reviving cache entry
        clock_now[0] = 1200.0
        exists_override[0] = None
        table.prune_expired()
        assert chain_rules == []
        assert table.allow_ips(
            ["93.184.216.95"], [], v4_ttls={"93.184.216.95": 60}, now=1200.0, deadline=1205.0
        ) == (False, True)
        assert "93.184.216.95" not in table.allowed_v4
        assert (False, "93.184.216.95") in table.pending_removals

        exists_override[0] = "auto"
        table.drain_pending_removals()
        assert chain_rules == []
        assert not table.pending_removals
