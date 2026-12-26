"""Tests for DNS proxy generation and logic."""

import struct

import pytest

from bui.core.model.network_filter import FilterMode, HostnameFilter
from bui.core.net.dns_proxy import (
    DNS_PROXY_SCRIPT,
    generate_dns_proxy_script,
    get_dns_proxy_init_commands,
    get_host_nameservers,
    has_host_dns,
    needs_dns_proxy,
)


class TestGetHostNameservers:
    """Test get_host_nameservers function."""

    def test_returns_list(self):
        """Returns a list of nameservers."""
        result = get_host_nameservers()
        assert isinstance(result, list)
        # May be empty if no DNS configured, but should be a list

    def test_includes_localhost(self):
        """Localhost entries are included (no loop in sandboxed namespace)."""
        from unittest.mock import patch

        mock_content = "nameserver 127.0.0.53\nnameserver 8.8.8.8"
        with patch("pathlib.Path.exists", return_value=True):
            with patch("pathlib.Path.read_text", return_value=mock_content):
                result = get_host_nameservers()
                assert "127.0.0.53" in result
                assert "8.8.8.8" in result

    def test_no_fallback(self):
        """Returns empty list if no nameservers found (no fallback to external DNS)."""
        from unittest.mock import patch

        with patch("pathlib.Path.exists", return_value=False):
            result = get_host_nameservers()
            assert result == []

    def test_parses_multiple_nameservers(self):
        """Parses multiple nameserver entries."""
        from unittest.mock import patch

        mock_content = "nameserver 8.8.8.8\nnameserver 8.8.4.4\nnameserver 1.1.1.1"
        with patch("pathlib.Path.exists", return_value=True):
            with patch("pathlib.Path.read_text", return_value=mock_content):
                result = get_host_nameservers()
                assert "8.8.8.8" in result
                assert "8.8.4.4" in result
                assert "1.1.1.1" in result


class TestHasHostDns:
    """Test has_host_dns function."""

    def test_returns_true_when_nameservers_exist(self):
        """Returns True when nameservers are configured."""
        from unittest.mock import patch

        mock_content = "nameserver 8.8.8.8"
        with patch("pathlib.Path.exists", return_value=True):
            with patch("pathlib.Path.read_text", return_value=mock_content):
                assert has_host_dns() is True

    def test_returns_false_when_no_nameservers(self):
        """Returns False when no nameservers are configured."""
        from unittest.mock import patch

        with patch("pathlib.Path.exists", return_value=False):
            assert has_host_dns() is False

    def test_returns_false_for_empty_resolv_conf(self):
        """Returns False when resolv.conf has no nameserver lines."""
        from unittest.mock import patch

        mock_content = "# This is a comment\nsearch example.com"
        with patch("pathlib.Path.exists", return_value=True):
            with patch("pathlib.Path.read_text", return_value=mock_content):
                assert has_host_dns() is False


class TestNeedsDnsProxy:
    """Test needs_dns_proxy function."""

    def test_returns_false_when_mode_off(self):
        """Returns False when hostname filter mode is OFF."""
        hf = HostnameFilter(mode=FilterMode.OFF, hosts=["example.com"])
        assert needs_dns_proxy(hf) is False

    def test_returns_false_when_no_hosts(self):
        """Returns False when no hosts configured."""
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=[])
        assert needs_dns_proxy(hf) is False

    def test_returns_true_for_blacklist_with_hosts(self):
        """Returns True for blacklist mode with hosts."""
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["malware.com"])
        assert needs_dns_proxy(hf) is True

    def test_returns_true_for_whitelist_with_hosts(self):
        """Returns True for whitelist mode with hosts."""
        hf = HostnameFilter(mode=FilterMode.WHITELIST, hosts=["github.com"])
        assert needs_dns_proxy(hf) is True


class TestGenerateDnsProxyScript:
    """Test generate_dns_proxy_script function."""

    def test_generates_valid_python(self):
        """Generated script is valid Python syntax."""
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["example.com"])
        script = generate_dns_proxy_script(hf)
        # This should not raise SyntaxError
        compile(script, "<dns_proxy>", "exec")

    def test_embeds_blacklist_mode(self):
        """Blacklist mode is embedded correctly."""
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["evil.com"])
        script = generate_dns_proxy_script(hf)
        assert 'MODE = "blacklist"' in script

    def test_embeds_whitelist_mode(self):
        """Whitelist mode is embedded correctly."""
        hf = HostnameFilter(mode=FilterMode.WHITELIST, hosts=["good.com"])
        script = generate_dns_proxy_script(hf)
        assert 'MODE = "whitelist"' in script

    def test_embeds_hosts(self):
        """Hosts list is embedded correctly."""
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["a.com", "b.org"])
        script = generate_dns_proxy_script(hf)
        assert "['a.com', 'b.org']" in script

    def test_embeds_upstream_dns(self):
        """Upstream DNS is embedded correctly."""
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        script = generate_dns_proxy_script(hf, upstream_dns="8.8.8.8")
        assert 'UPSTREAM_DNS = "8.8.8.8"' in script

    def test_default_upstream_dns_from_host(self):
        """Default upstream DNS is read from host's resolv.conf."""
        from unittest.mock import patch

        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        # Mock the host nameservers
        with patch("bui.core.net.dns_proxy.get_host_nameservers", return_value=["9.9.9.9"]):
            script = generate_dns_proxy_script(hf)
            assert 'UPSTREAM_DNS = "9.9.9.9"' in script

    def test_raises_when_no_dns_available(self):
        """Raises ValueError when no upstream DNS is available."""
        from unittest.mock import patch

        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        # Mock no nameservers available
        with patch("bui.core.net.dns_proxy.get_host_nameservers", return_value=[]):
            with pytest.raises(ValueError, match="No DNS nameservers configured"):
                generate_dns_proxy_script(hf)

    def test_explicit_upstream_dns_bypasses_check(self):
        """Explicit upstream_dns parameter bypasses host DNS check."""
        from unittest.mock import patch

        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        # Even with no host nameservers, explicit upstream works
        with patch("bui.core.net.dns_proxy.get_host_nameservers", return_value=[]):
            script = generate_dns_proxy_script(hf, upstream_dns="8.8.8.8")
            assert 'UPSTREAM_DNS = "8.8.8.8"' in script

    def test_rejects_invalid_dns_address(self):
        """Rejects invalid DNS addresses to prevent code injection."""
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        # Attempt code injection via malicious DNS address
        with pytest.raises(ValueError, match="Invalid DNS server address"):
            generate_dns_proxy_script(hf, upstream_dns='"; import os; os.system("evil"); "')

    def test_accepts_ipv4_address(self):
        """Accepts valid IPv4 addresses."""
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        script = generate_dns_proxy_script(hf, upstream_dns="192.168.1.1")
        assert 'UPSTREAM_DNS = "192.168.1.1"' in script

    def test_accepts_ipv6_address(self):
        """Accepts valid IPv6 addresses."""
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        script = generate_dns_proxy_script(hf, upstream_dns="2001:4860:4860::8888")
        assert 'UPSTREAM_DNS = "2001:4860:4860::8888"' in script

    def test_rejects_hostname_as_dns(self):
        """Rejects hostnames (only IP addresses allowed)."""
        hf = HostnameFilter(mode=FilterMode.BLACKLIST, hosts=["test.com"])
        with pytest.raises(ValueError, match="Invalid DNS server address"):
            generate_dns_proxy_script(hf, upstream_dns="dns.google.com")


class TestGetDnsProxyInitCommands:
    """Test get_dns_proxy_init_commands function."""

    def test_mentions_robind_resolv_conf(self):
        """Init commands mention ro-bind for /etc/resolv.conf."""
        commands = get_dns_proxy_init_commands("/tmp/dns_proxy.py")
        # resolv.conf is now ro-bind mounted by bwrap, not created by init script
        assert "ro-bind" in commands
        assert "127.0.0.1" in commands

    def test_starts_proxy_in_background(self):
        """Init commands start proxy in background using quoted sys.executable and script path (#167)."""
        import shlex
        import sys

        commands = get_dns_proxy_init_commands("/tmp/dir with space/dns_proxy.py", pid_file="/tmp/my pid.pid")
        assert f"{shlex.quote(sys.executable)} '/tmp/dir with space/dns_proxy.py' &" in commands
        assert "> '/tmp/my pid.pid'" in commands

    def test_stores_pid(self):
        """Init commands store proxy PID."""
        commands = get_dns_proxy_init_commands("/tmp/dns_proxy.py")
        assert "DNS_PROXY_PID=$!" in commands

    def test_verifies_proxy_running(self):
        """Init commands verify proxy is running."""
        commands = get_dns_proxy_init_commands("/tmp/dns_proxy.py")
        assert "kill -0 $DNS_PROXY_PID" in commands


# ============================================================================
# DNS Protocol Tests
# These test the parsing/generation logic embedded in the DNS proxy script
# ============================================================================


def build_dns_query(hostname: str, qtype: int = 1) -> bytes:
    """Build a minimal DNS query packet for testing.

    Args:
        hostname: Hostname to query (e.g., "github.com")
        qtype: Query type (1=A, 28=AAAA)

    Returns:
        Raw DNS query packet
    """
    # Transaction ID
    txn_id = b"\x12\x34"

    # Flags: RD=1 (recursion desired)
    flags = struct.pack("!H", 0x0100)

    # Counts: 1 question, 0 answers, 0 authority, 0 additional
    counts = struct.pack("!HHHH", 1, 0, 0, 0)

    # Question section: encode hostname
    qname = b""
    for label in hostname.split("."):
        qname += bytes([len(label)]) + label.encode("ascii")
    qname += b"\x00"  # Null terminator

    # QTYPE and QCLASS (IN)
    qtype_qclass = struct.pack("!HH", qtype, 1)

    return txn_id + flags + counts + qname + qtype_qclass


MAX_COMPRESSION_DEPTH = 10  # Must match dns_proxy_script.py


def parse_qname_impl(
    data: bytes, offset: int, depth: int = 0, visited: set | None = None
) -> tuple[str, int]:
    """Reference implementation of parse_qname for testing.

    This mirrors the logic in the embedded proxy script.
    """
    if visited is None:
        visited = set()

    if depth > MAX_COMPRESSION_DEPTH:
        return "", offset

    # Cycle detection: a compression pointer that loops back to an offset we
    # already followed would otherwise be re-followed until the depth limit.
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
        if length & 0xC0 == 0xC0:
            if offset + 2 > len(data):
                break
            pointer = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            label, _ = parse_qname_impl(data, pointer, depth + 1, visited)
            labels.append(label)
            offset += 2
            break
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), offset


def make_nxdomain_impl(query: bytes) -> bytes:
    """Reference implementation of make_nxdomain for testing."""
    if len(query) < 12:
        return b""

    txn_id = query[0:2]
    flags = struct.pack("!H", 0x8183)
    counts = struct.pack("!HHHH", 1, 0, 0, 0)

    question_start = 12
    question_end = question_start
    while question_end < len(query) and query[question_end] != 0:
        question_end += query[question_end] + 1
    question_end += 5

    question = query[question_start:question_end]
    return txn_id + flags + counts + question


def should_block_impl(hostname: str, mode: str, hosts: list[str]) -> bool:
    """Reference implementation of should_block for testing."""
    hostname = hostname.lower().rstrip(".")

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

        # Subdomain match
        if hostname.endswith("." + pattern):
            return mode == "blacklist"

    return mode == "whitelist"


class TestParseQname:
    """Test DNS QNAME parsing."""

    def test_simple_hostname(self):
        """Parse simple two-label hostname."""
        query = build_dns_query("example.com")
        qname, _ = parse_qname_impl(query, 12)
        assert qname == "example.com"

    def test_three_label_hostname(self):
        """Parse three-label hostname."""
        query = build_dns_query("www.example.com")
        qname, _ = parse_qname_impl(query, 12)
        assert qname == "www.example.com"

    def test_long_subdomain(self):
        """Parse hostname with long subdomain."""
        query = build_dns_query("api.v2.service.example.com")
        qname, _ = parse_qname_impl(query, 12)
        assert qname == "api.v2.service.example.com"

    def test_single_label(self):
        """Parse single-label hostname (like 'localhost')."""
        query = build_dns_query("localhost")
        qname, _ = parse_qname_impl(query, 12)
        assert qname == "localhost"

    def test_compression_pointer_loop_does_not_crash(self):
        """Circular compression pointers don't cause infinite recursion (CVE-like DoS)."""
        # Build a malicious DNS packet with circular compression pointers
        # Header: 12 bytes
        txn_id = b"\x12\x34"
        flags = b"\x01\x00"  # Standard query
        counts = b"\x00\x01\x00\x00\x00\x00\x00\x00"  # 1 question

        # Question at offset 12: compression pointer pointing to itself (offset 12)
        # 0xC0 | 0x0C = 0xC00C -> pointer to offset 12
        circular_pointer = b"\xc0\x0c"  # Points back to offset 12
        qtype_qclass = b"\x00\x01\x00\x01"

        malicious_packet = txn_id + flags + counts + circular_pointer + qtype_qclass

        # This should NOT crash with RecursionError - should return gracefully
        qname, _ = parse_qname_impl(malicious_packet, 12)
        # Result should be empty or partial, but NOT crash
        assert isinstance(qname, str)

    def test_deep_compression_chain_limited(self):
        """Deep compression pointer chains are limited to prevent stack overflow."""
        # Create a packet with a chain of compression pointers
        # Each pointer points to the next, creating MAX_COMPRESSION_DEPTH+ levels
        txn_id = b"\x12\x34"
        flags = b"\x01\x00"
        counts = b"\x00\x01\x00\x00\x00\x00\x00\x00"
        header = txn_id + flags + counts  # 12 bytes

        # Create chain: offset 12 -> 14 -> 16 -> ... until we exceed depth limit
        # Each compression pointer is 2 bytes: 0xC0 | (offset >> 8), offset & 0xFF
        chain = b""
        for i in range(MAX_COMPRESSION_DEPTH + 5):
            next_offset = 12 + (i + 1) * 2
            if next_offset > 0x3FFF:
                break
            chain += bytes([0xC0 | (next_offset >> 8), next_offset & 0xFF])
        # End with actual label
        chain += b"\x03foo\x00"
        qtype_qclass = b"\x00\x01\x00\x01"

        packet = header + chain + qtype_qclass

        # Should not crash, depth limit should stop recursion
        qname, _ = parse_qname_impl(packet, 12)
        assert isinstance(qname, str)

    def test_compression_cycle_detected_below_depth_limit(self, monkeypatch):
        """A pointer cycle is followed at most once per offset, not up to the
        depth limit (#93 cycle detection).

        Build a 2-node cycle (offset 12 -> 14 -> 12). Without cycle detection
        the recursion would continue until MAX_COMPRESSION_DEPTH; with it, each
        offset is visited once. We count recursive calls to prove the bound.
        """
        import sys

        mod = sys.modules[__name__]

        txn_id = b"\x12\x34"
        flags = b"\x01\x00"
        counts = b"\x00\x01\x00\x00\x00\x00\x00\x00"  # 12-byte header
        # offset 12 -> pointer to 14 ; offset 14 -> pointer to 12
        body = bytes([0xC0, 14]) + bytes([0xC0, 12])
        packet = txn_id + flags + counts + body

        calls = {"n": 0}
        real = mod.parse_qname_impl

        def counting(data, offset, depth=0, visited=None):
            calls["n"] += 1
            return real(data, offset, depth, visited)

        monkeypatch.setattr(mod, "parse_qname_impl", counting)

        qname, _ = mod.parse_qname_impl(packet, 12)
        assert isinstance(qname, str)
        # Two unique offsets in the cycle -> at most 3 calls (initial + 2).
        # Without cycle detection this would be MAX_COMPRESSION_DEPTH + 2 = 12.
        assert calls["n"] <= 3, f"cycle not detected: {calls['n']} recursive calls"


class TestMakeNxdomain:
    """Test NXDOMAIN response generation."""

    def test_preserves_transaction_id(self):
        """Response preserves query transaction ID."""
        query = build_dns_query("blocked.com")
        response = make_nxdomain_impl(query)
        assert response[0:2] == query[0:2]

    def test_sets_qr_flag(self):
        """Response has QR flag set (response, not query)."""
        query = build_dns_query("blocked.com")
        response = make_nxdomain_impl(query)
        flags = struct.unpack("!H", response[2:4])[0]
        assert flags & 0x8000  # QR bit set

    def test_sets_rcode_nxdomain(self):
        """Response has RCODE=3 (NXDOMAIN)."""
        query = build_dns_query("blocked.com")
        response = make_nxdomain_impl(query)
        flags = struct.unpack("!H", response[2:4])[0]
        rcode = flags & 0x000F
        assert rcode == 3

    def test_preserves_question_section(self):
        """Response includes original question."""
        query = build_dns_query("blocked.com")
        response = make_nxdomain_impl(query)
        # Question starts at offset 12 in both query and response
        # Find end of question in query
        qend = 12
        while query[qend] != 0:
            qend += query[qend] + 1
        qend += 5  # null + QTYPE + QCLASS
        assert query[12:qend] == response[12:12 + (qend - 12)]

    def test_rejects_short_query(self):
        """Short queries return empty response."""
        response = make_nxdomain_impl(b"\x00" * 11)
        assert response == b""


class TestShouldBlock:
    """Test hostname blocking logic."""

    def test_blacklist_exact_match_blocks(self):
        """Blacklist mode blocks exact hostname match."""
        assert should_block_impl("evil.com", "blacklist", ["evil.com"]) is True

    def test_blacklist_no_match_allows(self):
        """Blacklist mode allows non-matching hostname."""
        assert should_block_impl("good.com", "blacklist", ["evil.com"]) is False

    def test_blacklist_subdomain_blocks(self):
        """Blacklist mode blocks subdomains of blocked hosts."""
        assert should_block_impl("api.evil.com", "blacklist", ["evil.com"]) is True
        assert should_block_impl("cdn.api.evil.com", "blacklist", ["evil.com"]) is True

    def test_blacklist_partial_no_match(self):
        """Blacklist doesn't match partial names."""
        assert should_block_impl("notevil.com", "blacklist", ["evil.com"]) is False
        assert should_block_impl("evil.com.attacker.com", "blacklist", ["evil.com"]) is False

    def test_whitelist_exact_match_allows(self):
        """Whitelist mode allows exact hostname match."""
        assert should_block_impl("good.com", "whitelist", ["good.com"]) is False

    def test_whitelist_no_match_blocks(self):
        """Whitelist mode blocks non-matching hostname."""
        assert should_block_impl("other.com", "whitelist", ["good.com"]) is True

    def test_whitelist_subdomain_allows(self):
        """Whitelist mode allows subdomains of allowed hosts."""
        assert should_block_impl("api.good.com", "whitelist", ["good.com"]) is False
        assert should_block_impl("cdn.api.good.com", "whitelist", ["good.com"]) is False

    def test_case_insensitive(self):
        """Matching is case-insensitive."""
        assert should_block_impl("EVIL.COM", "blacklist", ["evil.com"]) is True
        assert should_block_impl("evil.com", "blacklist", ["EVIL.COM"]) is True

    def test_trailing_dot_handled(self):
        """Trailing dots are handled correctly."""
        assert should_block_impl("evil.com.", "blacklist", ["evil.com"]) is True

    def test_multiple_hosts(self):
        """Multiple hosts in list are checked."""
        hosts = ["a.com", "b.com", "c.com"]
        assert should_block_impl("a.com", "blacklist", hosts) is True
        assert should_block_impl("b.com", "blacklist", hosts) is True
        assert should_block_impl("d.com", "blacklist", hosts) is False

    def test_wildcard_blocks_subdomains(self):
        """Wildcard *.example.com blocks subdomains."""
        assert should_block_impl("api.example.com", "blacklist", ["*.example.com"]) is True
        assert should_block_impl("cdn.api.example.com", "blacklist", ["*.example.com"]) is True

    def test_wildcard_does_not_block_base_domain(self):
        """Wildcard *.example.com does NOT block example.com itself."""
        assert should_block_impl("example.com", "blacklist", ["*.example.com"]) is False

    def test_wildcard_whitelist(self):
        """Wildcard works in whitelist mode."""
        assert should_block_impl("api.allowed.com", "whitelist", ["*.allowed.com"]) is False
        assert should_block_impl("other.com", "whitelist", ["*.allowed.com"]) is True
        # Base domain not matched by wildcard
        assert should_block_impl("allowed.com", "whitelist", ["*.allowed.com"]) is True

    def test_wildcard_with_regular_patterns(self):
        """Wildcard patterns can be mixed with regular patterns."""
        hosts = ["exact.com", "*.wildcard.com"]
        assert should_block_impl("exact.com", "blacklist", hosts) is True
        assert should_block_impl("sub.wildcard.com", "blacklist", hosts) is True
        assert should_block_impl("wildcard.com", "blacklist", hosts) is False
        assert should_block_impl("other.com", "blacklist", hosts) is False


class TestDnsProxyIntegration:
    """Integration tests for DNS proxy generation."""

    def test_full_blacklist_workflow(self):
        """Complete blacklist workflow generates valid script."""
        hf = HostnameFilter(
            mode=FilterMode.BLACKLIST,
            hosts=["malware.com", "tracker.net", "ads.example.org"],
        )
        script = generate_dns_proxy_script(hf)

        # Script should compile
        compile(script, "<test>", "exec")

        # Script should have correct configuration
        assert 'MODE = "blacklist"' in script
        assert "malware.com" in script
        assert "tracker.net" in script

    def test_full_whitelist_workflow(self):
        """Complete whitelist workflow generates valid script."""
        hf = HostnameFilter(
            mode=FilterMode.WHITELIST,
            hosts=["github.com", "npmjs.org", "pypi.org"],
        )
        script = generate_dns_proxy_script(hf)

        # Script should compile
        compile(script, "<test>", "exec")

        # Script should have correct configuration
        assert 'MODE = "whitelist"' in script
        assert "github.com" in script

    def test_special_characters_in_hosts_escaped(self):
        """Hosts with special characters are properly escaped."""
        hf = HostnameFilter(
            mode=FilterMode.BLACKLIST,
            hosts=["test-site.example.com", "site_with_underscore.com"],
        )
        script = generate_dns_proxy_script(hf)

        # Should still compile
        compile(script, "<test>", "exec")

    def test_hardened_dns_proxy_rejects_malformed_queries_and_populates_bui_dns_allow(self):
        """Regression (#167): malformed/multi-question/cyclic queries fail closed; A/AAAA allowlist skips blacklisted CIDRs."""
        import socket as _socket
        from unittest.mock import patch as _patch

        hf = HostnameFilter(mode=FilterMode.WHITELIST, hosts=["github.com"])
        code = generate_dns_proxy_script(
            hf,
            upstream_dns="169.254.53.53",
            deny_hosts=["gist.github.com"],
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            blocked_cidrs=["127.0.0.0/8", "169.254.0.0/16", "fc00::/7"],
        )
        ns: dict = {}
        exec(compile(code, "<dns_proxy>", "exec"), ns)

        # Empty hostname ALWAYS fails closed, even in blacklist or off mode
        assert ns["should_block"]("") is True
        # Deny override blocks subdomain even when parent domain is whitelisted
        assert ns["should_block"]("api.github.com") is False
        assert ns["should_block"]("gist.github.com") is True

        # Multi-question query (QDCOUNT=2) is rejected fail-closed
        multi_q = (
            b"\x12\x34\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00"
            b"\x06github\x03com\x00\x00\x01\x00\x01"
            b"\x04evil\x03com\x00\x00\x01\x00\x01"
        )
        assert ns["parse_query"](multi_q) == ("", False)

        # Cyclic compression pointer is rejected fail-closed
        cyclic = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01"
        assert ns["parse_query"](cyclic) == ("", False)

        # Reserved label bits (0x40) rejected fail-closed
        bad_bits = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x41a\x00\x00\x01\x00\x01"
        assert ns["parse_query"](bad_bits) == ("", False)

        # Control characters in label rejected fail-closed
        ctrl_label = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04a\x1b[c\x00\x00\x01\x00\x01"
        assert ns["parse_query"](ctrl_label) == ("", False)

        # Valid A + AAAA DNS response extracts IPs and populates BUI_DNS_ALLOW (skipping blacklisted CIDRs!)
        q = build_dns_query("github.com")
        # Build DNS response with 3 answers: public IPv4 140.82.121.4, blacklisted 127.0.0.1, public IPv6 2606:50c0:8000::153
        resp_hdr = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 3, 0, 0)
        question = q[12:]
        ans1 = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + _socket.inet_aton("140.82.121.4")
        ans2 = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + _socket.inet_aton("127.0.0.1")
        ans3 = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + _socket.inet_pton(_socket.AF_INET6, "2606:50c0:8000::153")
        ipv4s, ipv6s = ns["extract_response_ips"](resp_hdr + question + ans1 + ans2 + ans3)
        assert ipv4s == ["140.82.121.4", "127.0.0.1"]
        assert ipv6s == ["2606:50c0:8000::153"]

        calls = []
        with _patch.object(ns["subprocess"], "run", side_effect=lambda cmd, **kw: calls.append(cmd)):
            ns["allow_resolved_ips"](ipv4s, ipv6s)

        assert ["/sbin/iptables", "-A", "BUI_DNS_ALLOW", "-d", "140.82.121.4/32", "-j", "ACCEPT"] in calls
        assert ["/sbin/ip6tables", "-A", "BUI_DNS_ALLOW", "-d", "2606:50c0:8000::153/128", "-j", "ACCEPT"] in calls
        # Blacklisted 127.0.0.1 must NEVER be added to BUI_DNS_ALLOW (anti-rebinding)
        assert not any("127.0.0.1" in arg for cmd in calls for arg in cmd)
