"""Tests for network filter model."""

import pytest

from bui.core.model.network_filter import (
    FilterMode,
    HostnameFilter,
    IPFilter,
    NetworkFilter,
    NetworkMode,
    PortForwarding,
)


class TestFilterMode:
    """Test FilterMode enum."""

    def test_values(self):
        """FilterMode has expected values."""
        assert FilterMode.OFF.value == "off"
        assert FilterMode.WHITELIST.value == "whitelist"
        assert FilterMode.BLACKLIST.value == "blacklist"

    def test_from_string(self):
        """FilterMode can be created from string."""
        assert FilterMode("off") == FilterMode.OFF
        assert FilterMode("whitelist") == FilterMode.WHITELIST
        assert FilterMode("blacklist") == FilterMode.BLACKLIST


class TestHostnameFilter:
    """Test HostnameFilter dataclass."""

    def test_defaults(self):
        """HostnameFilter has correct defaults."""
        hf = HostnameFilter()
        assert hf.mode == FilterMode.OFF
        assert hf.hosts == []

    def test_with_hosts(self):
        """HostnameFilter can be created with hosts."""
        hf = HostnameFilter(
            mode=FilterMode.WHITELIST,
            hosts=["github.com", "registry.npmjs.org"],
        )
        assert hf.mode == FilterMode.WHITELIST
        assert len(hf.hosts) == 2
        assert "github.com" in hf.hosts


class TestIPFilter:
    """Test IPFilter dataclass."""

    def test_defaults(self):
        """IPFilter has correct defaults."""
        ipf = IPFilter()
        assert ipf.mode == FilterMode.OFF
        assert ipf.cidrs == []

    def test_with_cidrs(self):
        """IPFilter can be created with CIDRs."""
        ipf = IPFilter(
            mode=FilterMode.BLACKLIST,
            cidrs=["10.0.0.0/8", "192.168.0.0/16"],
        )
        assert ipf.mode == FilterMode.BLACKLIST
        assert len(ipf.cidrs) == 2


class TestPortForwarding:
    """Test PortForwarding dataclass."""

    def test_defaults(self):
        """PortForwarding has correct defaults."""
        pf = PortForwarding()
        assert pf.expose_ports == []
        assert pf.host_ports == []

    def test_with_ports(self):
        """PortForwarding can be created with ports."""
        pf = PortForwarding(
            expose_ports=[8080, 3000],
            host_ports=[5432, 6379],
        )
        assert len(pf.expose_ports) == 2
        assert len(pf.host_ports) == 2
        assert 8080 in pf.expose_ports
        assert 5432 in pf.host_ports


class TestNetworkFilter:
    """Test NetworkFilter dataclass."""

    def test_defaults(self):
        """NetworkFilter has correct defaults."""
        nf = NetworkFilter()
        assert nf.enabled is False
        assert nf.hostname_filter.mode == FilterMode.OFF
        assert nf.ip_filter.mode == FilterMode.OFF
        assert nf.port_forwarding.expose_ports == []
        assert nf.port_forwarding.host_ports == []

    def test_requires_pasta_disabled(self):
        """requires_pasta returns False when mode is OFF."""
        nf = NetworkFilter(mode=NetworkMode.OFF)
        assert nf.requires_pasta() is False

    def test_requires_pasta_enabled_no_rules(self):
        """requires_pasta returns True in FILTER mode even with no rules so it never silently degrades to --share-net (#196)."""
        nf = NetworkFilter(mode=NetworkMode.FILTER)
        assert nf.requires_pasta() is True

    def test_requires_pasta_with_hostname_filter(self):
        """requires_pasta returns True with hostname filter."""
        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            hostname_filter=HostnameFilter(
                mode=FilterMode.WHITELIST,
                hosts=["github.com"],
            ),
        )
        assert nf.requires_pasta() is True

    def test_requires_pasta_with_ip_filter(self):
        """requires_pasta returns True with IP filter."""
        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["10.0.0.0/8"],
            ),
        )
        assert nf.requires_pasta() is True

    def test_requires_pasta_with_ports(self):
        """requires_pasta returns True with port forwarding."""
        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            port_forwarding=PortForwarding(host_ports=[5432]),
        )
        assert nf.requires_pasta() is True

    def test_requires_pasta_audit_mode(self):
        """requires_pasta returns True in audit mode."""
        nf = NetworkFilter(mode=NetworkMode.AUDIT)
        assert nf.requires_pasta() is True

    def test_is_audit_mode(self):
        """is_audit_mode returns True when mode is AUDIT."""
        nf = NetworkFilter(mode=NetworkMode.AUDIT)
        assert nf.is_audit_mode() is True
        assert nf.is_filter_mode() is False

    def test_is_filter_mode(self):
        """is_filter_mode returns True when mode is FILTER."""
        nf = NetworkFilter(mode=NetworkMode.FILTER)
        assert nf.is_filter_mode() is True
        assert nf.is_audit_mode() is False

    def test_enabled_property_backwards_compat(self):
        """enabled property works for backwards compatibility."""
        nf = NetworkFilter()
        assert nf.enabled is False
        nf.enabled = True
        assert nf.mode == NetworkMode.FILTER
        nf.enabled = False
        assert nf.mode == NetworkMode.OFF

    def test_has_any_rules_false(self):
        """has_any_rules returns False when no filters active."""
        nf = NetworkFilter()
        assert nf.has_any_rules() is False

    def test_has_any_rules_hostname(self):
        """has_any_rules returns True with hostname filter."""
        nf = NetworkFilter(
            hostname_filter=HostnameFilter(mode=FilterMode.WHITELIST),
        )
        assert nf.has_any_rules() is True

    def test_has_any_rules_ip(self):
        """has_any_rules returns True with IP filter."""
        nf = NetworkFilter(
            ip_filter=IPFilter(mode=FilterMode.BLACKLIST),
        )
        assert nf.has_any_rules() is True

    def test_has_port_forwards_false(self):
        """has_port_forwards returns False when no ports."""
        nf = NetworkFilter()
        assert nf.has_port_forwards() is False

    def test_has_port_forwards_true(self):
        """has_port_forwards returns True with ports."""
        # Test with host ports
        nf = NetworkFilter(
            port_forwarding=PortForwarding(host_ports=[5432]),
        )
        assert nf.has_port_forwards() is True
        # Test with expose ports
        nf2 = NetworkFilter(
            port_forwarding=PortForwarding(expose_ports=[8080]),
        )
        assert nf2.has_port_forwards() is True


class TestBatch5DefaultRouteDnsSuppressionAndDenyChain:
    """#357 & #370: Upstream DNS suppression and BUI_DNS_DENY chain placement."""

    def test_blacklist_covers_default_route_detection(self):
        from bui.core.net.iptables import blacklist_covers_default_route

        assert blacklist_covers_default_route(["0.0.0.0/0"]) is True
        assert blacklist_covers_default_route(["::/0"]) is True
        assert blacklist_covers_default_route(["0.0.0.0/1", "128.0.0.0/1"]) is True
        assert blacklist_covers_default_route(["::/1", "8000::/1"]) is True
        assert blacklist_covers_default_route(["10.0.0.0/8", "192.168.0.0/16"]) is False
        assert blacklist_covers_default_route([]) is False

    @pytest.mark.parametrize(
        ("ip_mode", "cidrs", "dns_mode", "expected"),
        [
            ("whitelist", [], "off", True),
            ("whitelist", ["198.51.100.1/32"], "blacklist", True),
            ("whitelist", ["198.51.100.1/32"], "whitelist", False),
            ("blacklist", ["0.0.0.0/0", "::/0"], "off", True),
            ("blacklist", ["0.0.0.0/0"], "blacklist", True),
            ("blacklist", ["0.0.0.0/1", "128.0.0.0/1"], "off", True),
            ("blacklist", ["0.0.0.0/0", "::/0"], "whitelist", False),
            ("blacklist", ["10.0.0.0/8", "fc00::/7"], "off", False),
            ("blacklist", ["10.0.0.0/8", "fc00::/7"], "blacklist", False),
            ("off", [], "off", False),
        ],
    )
    def test_should_suppress_upstream_dns_matrix(self, ip_mode, cidrs, dns_mode, expected):
        from bui.core.net.iptables import should_suppress_upstream_dns

        assert should_suppress_upstream_dns(ip_mode, cidrs, dns_mode) is expected

    @pytest.mark.parametrize(
        ("ip_mode", "cidrs", "dns_mode"),
        [
            (FilterMode.BLACKLIST, ["0.0.0.0/0", "::/0"], FilterMode.OFF),
            (FilterMode.BLACKLIST, ["0.0.0.0/0", "::/0"], FilterMode.BLACKLIST),
            (FilterMode.WHITELIST, ["198.51.100.1/32"], FilterMode.BLACKLIST),
        ],
    )
    def test_iptables_omits_upstream_dns_accept_and_places_dns_deny_chain(
        self, ip_mode, cidrs, dns_mode
    ):
        from bui.core.net.dns_forward import DNSForwarding
        from bui.core.net.iptables import DNS_DENY_CHAIN, generate_iptables_rules

        nf = NetworkFilter(
            mode=NetworkMode.FILTER,
            ip_filter=IPFilter(mode=ip_mode, cidrs=list(cidrs)),
            hostname_filter=HostnameFilter(mode=dns_mode, hosts=["bad.example"] if dns_mode == FilterMode.BLACKLIST else []),
        )
        dns_fwd = DNSForwarding(servers=(("169.254.53.53", "192.168.1.1"), ("fd00:53::53", "2001:db8::53")))
        for proxy_active in (False, True):
            v4, v6 = generate_iptables_rules(nf, dns_forwarding=dns_fwd, force_dns_proxy=proxy_active)
            all_rules = v4 + v6
            # No upstream DNS ACCEPT rules emitted (neither direct alias nor 0x53 proxy egress)
            assert not any("169.254.53.53" in r and "-j ACCEPT" in r for r in all_rules)
            assert not any("fd00:53::53" in r and "-j ACCEPT" in r for r in all_rules)
            assert not any("--mark 0x53 -j ACCEPT" in r for r in all_rules)
            # Alias DROP remains in place
            assert any("169.254.53.53 -j DROP" in r for r in v4)
            assert any("fd00:53::53 -j DROP" in r for r in v6)
            if proxy_active or dns_mode != FilterMode.OFF:
                assert f"iptables -A OUTPUT -j {DNS_DENY_CHAIN}" in v4
                assert f"ip6tables -A OUTPUT -j {DNS_DENY_CHAIN}" in v6
                if ip_mode == FilterMode.WHITELIST:
                    assert v4.index(f"iptables -A OUTPUT -j {DNS_DENY_CHAIN}") < v4.index(
                        "iptables -A OUTPUT -d 198.51.100.1/32 -j ACCEPT"
                    )
