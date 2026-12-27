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


def build_dns_query(hostname: str, qtype: int = 1) -> bytes:
    """Build a minimal DNS query packet for testing."""
    txn_id = b"\x12\x34"
    flags = struct.pack("!H", 0x0100)
    counts = struct.pack("!HHHH", 1, 0, 0, 0)
    qname = b""
    for label in hostname.split("."):
        qname += bytes([len(label)]) + label.encode("ascii")
    qname += b"\x00"
    qtype_qclass = struct.pack("!HH", qtype, 1)
    return txn_id + flags + counts + qname + qtype_qclass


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
            f"{shlex.quote(sys.executable)} {shlex.quote(str(DNS_PROXY_SCRIPT_PATH))} "
            "--config '/tmp/dir with space/dns_config.json' &"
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

        assert ["/sbin/iptables", "-A", "BUI_DNS_ALLOW", "-d", "140.82.121.4/32", "-j", "ACCEPT"] in calls
        assert ["/sbin/ip6tables", "-A", "BUI_DNS_ALLOW", "-d", "2606:50c0:8000::153/128", "-j", "ACCEPT"] in calls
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

        assert ["/sbin/iptables", "-A", "BUI_DNS_ALLOW", "-d", "140.82.121.4/32", "-j", "ACCEPT"] in calls
        assert ["/sbin/ip6tables", "-A", "BUI_DNS_ALLOW", "-d", "2606:50c0:8000::153/128", "-j", "ACCEPT"] in calls
        for forbidden in ("169.254.169.254", "192.168.1.1", "127.0.0.1", "fc00::1"):
            assert not any(forbidden in arg for cmd in calls for arg in cmd)

        # After TTL expires (t=1025 > 1000 + 20), next insert prunes expired entry with -D
        calls.clear()
        with patch.object(dns_proxy_script.subprocess, "run", side_effect=fake_run):
            proxy.allow_resolved_ips(["140.82.121.5"], [], v4_ttls={"140.82.121.5": 60}, now=1025.0)
        assert ["/sbin/iptables", "-D", "BUI_DNS_ALLOW", "-d", "140.82.121.4/32", "-j", "ACCEPT"] in calls

        # Failed iptables invocation (returncode != 0) must NOT cache the IP
        with patch.object(
            dns_proxy_script.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=1),
        ):
            proxy.allow_resolved_ips(["140.82.121.9"], [], now=1030.0)
        assert "140.82.121.9" not in proxy._allowed_v4
