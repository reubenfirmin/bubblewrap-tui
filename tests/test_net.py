"""Tests for net module utilities."""

from unittest.mock import patch, MagicMock

import pytest

from bui.core.model.network_filter import (
    FilterMode,
    HostnameFilter,
    IPFilter,
    NetworkFilter,
    PortForwarding,
)
from bui.core.net import (
    HostnameResolutionError,
    check_pasta,
    generate_iptables_rules,
    generate_init_script,
    generate_pasta_args,
    get_install_instructions,
    get_pasta_status,
    get_www_variant,
    is_ipv6,
    resolve_hostname,
    validate_cidr,
    validate_port,
)
from bui.core.net.iptables import _overlaps_loopback_v4, _overlaps_loopback_v6


class TestCheckPasta:
    """Test check_pasta function."""

    def test_returns_bool(self):
        """check_pasta returns a boolean."""
        result = check_pasta()
        assert isinstance(result, bool)

    @patch("shutil.which")
    def test_returns_true_when_installed(self, mock_which):
        """check_pasta returns True when installed."""
        mock_which.return_value = "/usr/bin/pasta"
        assert check_pasta() is True

    @patch("shutil.which")
    def test_returns_false_when_not_installed(self, mock_which):
        """check_pasta returns False when not installed."""
        mock_which.return_value = None
        assert check_pasta() is False


class TestGetInstallInstructions:
    """Test get_install_instructions function."""

    def test_returns_string(self):
        """get_install_instructions returns a string."""
        result = get_install_instructions()
        assert isinstance(result, str)
        assert "passt" in result


class TestIsIPv6:
    """Test is_ipv6 function."""

    def test_ipv4_address(self):
        """IPv4 address is not IPv6."""
        assert is_ipv6("192.168.1.1") is False

    def test_ipv4_cidr(self):
        """IPv4 CIDR is not IPv6."""
        assert is_ipv6("10.0.0.0/8") is False

    def test_ipv6_address(self):
        """IPv6 address is IPv6."""
        assert is_ipv6("2001:db8::1") is True

    def test_ipv6_cidr(self):
        """IPv6 CIDR is IPv6."""
        assert is_ipv6("2001:db8::/32") is True

    def test_invalid_returns_false(self):
        """Invalid address returns False."""
        assert is_ipv6("not an ip") is False


class TestValidateCidr:
    """Test validate_cidr function."""

    def test_valid_ipv4(self):
        """Valid IPv4 address is valid."""
        assert validate_cidr("192.168.1.1") is True

    def test_valid_ipv4_cidr(self):
        """Valid IPv4 CIDR is valid."""
        assert validate_cidr("10.0.0.0/8") is True

    def test_valid_ipv6(self):
        """Valid IPv6 address is valid."""
        assert validate_cidr("2001:db8::1") is True

    def test_valid_ipv6_cidr(self):
        """Valid IPv6 CIDR is valid."""
        assert validate_cidr("2001:db8::/32") is True

    def test_invalid(self):
        """Invalid address is invalid."""
        assert validate_cidr("not an ip") is False
        assert validate_cidr("256.1.1.1") is False


class TestValidatePort:
    """Test validate_port function."""

    def test_valid_int(self):
        """Valid port as int is valid."""
        assert validate_port(80) is True
        assert validate_port(443) is True
        assert validate_port(5432) is True

    def test_valid_string(self):
        """Valid port as string is valid."""
        assert validate_port("80") is True
        assert validate_port("443") is True

    def test_edge_cases(self):
        """Edge case ports."""
        assert validate_port(1) is True
        assert validate_port(65535) is True

    def test_invalid(self):
        """Invalid ports."""
        assert validate_port(0) is False
        assert validate_port(65536) is False
        assert validate_port(-1) is False
        assert validate_port("not a port") is False


class TestGetWwwVariant:
    """Test get_www_variant function."""

    def test_adds_www_to_bare_domain(self):
        """Bare domain gets www. prefix."""
        assert get_www_variant("github.com") == "www.github.com"
        assert get_www_variant("example.org") == "www.example.org"

    def test_strips_www_from_www_domain(self):
        """www. domain gets stripped."""
        assert get_www_variant("www.github.com") == "github.com"
        assert get_www_variant("www.example.org") == "example.org"

    def test_returns_none_for_invalid(self):
        """Invalid hostnames return None."""
        assert get_www_variant("localhost") is None  # No dot
        assert get_www_variant("") is None


class TestResolveHostname:
    """Test resolve_hostname function."""

    @patch("socket.getaddrinfo")
    def test_returns_ipv4_and_ipv6(self, mock_getaddrinfo):
        """resolve_hostname returns both IPv4 and IPv6."""
        import socket
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
        ]
        ipv4, ipv6 = resolve_hostname("example.com")
        assert "93.184.216.34" in ipv4
        assert "2606:2800:220:1:248:1893:25c8:1946" in ipv6

    @patch("socket.getaddrinfo")
    def test_raises_on_resolution_failure(self, mock_getaddrinfo):
        """resolve_hostname raises HostnameResolutionError on failure."""
        import socket

        mock_getaddrinfo.side_effect = socket.gaierror("Name resolution failed")
        with pytest.raises(HostnameResolutionError) as exc_info:
            resolve_hostname("nonexistent.invalid")
        assert "nonexistent.invalid" in str(exc_info.value)


class TestGenerateIptablesRules:
    """Test generate_iptables_rules function."""

    def test_basic_rules_always_present(self):
        """Basic loopback rules are always present."""
        nf = NetworkFilter()
        v4, v6 = generate_iptables_rules(nf)
        # Loopback rules
        assert any("-o lo" in r for r in v4)
        assert any("-i lo" in r for r in v4)

    def test_whitelist_adds_drop_all(self):
        """Whitelist mode adds DROP rule at end."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.WHITELIST,
                cidrs=["10.0.0.0/8"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)
        # Should have DROP rule
        assert any("-j DROP" in r and "-d" not in r for r in v4)

    def test_blacklist_does_not_add_drop_all(self):
        """Blacklist mode blocks listed CIDRs without catch-all DROP; blocks external DNS/DoT when proxy/alias active."""
        from bui.core.net.dns_forward import DNSForwarding

        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["10.0.0.0/8"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)
        # No unconditional catch-all DROP
        assert "iptables -A OUTPUT -j DROP" not in v4
        assert "ip6tables -A OUTPUT -j DROP" not in v6
        # Without DNS proxy or pasta DNS forwarding aliases, unmarked port 53 is not dropped
        assert "iptables -A OUTPUT -p udp --dport 53 -m mark ! --mark 0x53 -j DROP" not in v4

        # With pasta DNS forwarding aliases (standard runtime), external DNS (:53 without 0x53) and DoT (:853) ARE dropped (#167)
        dns_fwd = DNSForwarding(servers=(("169.254.53.53", "127.0.0.53"), ("fd00::53", "::1")))
        v4_fwd, v6_fwd = generate_iptables_rules(nf, dns_forwarding=dns_fwd)
        assert "iptables -A OUTPUT -j DROP" not in v4_fwd
        assert "iptables -A OUTPUT -p udp --dport 53 -m mark ! --mark 0x53 -j DROP" in v4_fwd
        assert "iptables -A OUTPUT -p tcp --dport 53 -m mark ! --mark 0x53 -j DROP" in v4_fwd
        assert "iptables -A OUTPUT -p tcp --dport 853 -j DROP" in v4_fwd
        assert "ip6tables -A OUTPUT -p tcp --dport 853 -j DROP" in v6_fwd

    def test_whitelist_ip_adds_accept(self):
        """Whitelist IP adds ACCEPT rule."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.WHITELIST,
                cidrs=["10.0.0.0/8"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)
        assert any("-d 10.0.0.0/8 -j ACCEPT" in r for r in v4)

    def test_blacklist_ip_adds_drop(self):
        """Blacklist IP adds DROP rule."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["192.168.1.0/24"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)
        assert any("-d 192.168.1.0/24 -j DROP" in r for r in v4)

    def test_ipv6_rules_generated(self):
        """IPv6 rules are generated for IPv6 CIDRs."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.WHITELIST,
                cidrs=["2001:db8::/32"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)
        assert any("2001:db8::/32" in r for r in v6)

    def test_hostname_filtering_uses_dns_proxy_and_dynamic_allowlist(self):
        """Hostname whitelist enforces BUI_DNS_ALLOW + default-DROP (Option 1A, #167)."""
        nf = NetworkFilter(
            hostname_filter=HostnameFilter(
                mode=FilterMode.WHITELIST,
                hosts=["example.com"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)
        # No static pre-resolved IP; uses dynamic BUI_DNS_ALLOW chain + default-DROP
        assert not any("93.184.216.34" in r for r in v4)
        assert "iptables -A OUTPUT -j BUI_DNS_ALLOW" in v4
        assert v4[-1] == "iptables -A OUTPUT -j DROP"
        assert "ip6tables -A OUTPUT -j BUI_DNS_ALLOW" in v6
        assert v6[-1] == "ip6tables -A OUTPUT -j DROP"

    def test_empty_hostname_whitelist_fails_closed_even_with_forced_dns_proxy(self):
        """Regression (#167): empty hostname whitelist must drop all egress even under live control."""
        nf = NetworkFilter(
            hostname_filter=HostnameFilter(mode=FilterMode.WHITELIST, hosts=[]),
        )
        v4, v6 = generate_iptables_rules(nf, force_dns_proxy=True)
        assert v4[-1] == "iptables -A OUTPUT -j DROP"
        assert v6[-1] == "ip6tables -A OUTPUT -j DROP"

    def test_init_script_quotes_binary_paths_and_creates_custom_chains(self):
        """Regression (#167): iptables paths with spaces/metacharacters are shell-quoted."""
        nf = NetworkFilter(
            hostname_filter=HostnameFilter(mode=FilterMode.WHITELIST, hosts=["example.com"]),
        )
        script = generate_init_script(
            nf,
            "/opt/my bin/iptables;id",
            "/opt/my bin/ip6tables",
            is_multicall=False,
        )
        assert "'/opt/my bin/iptables;id'" in script
        assert "'/opt/my bin/ip6tables'" in script
        assert "-N BUI_KILLSWITCH" in script
        assert "-N BUI_DNS_ALLOW" in script

    def test_ipv6_ndp_allowed_after_killswitch_before_drops(self):
        """IPv6 Neighbor Discovery (NS/NA) must be allowed after KILLSWITCH and before drops."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["fe80::/10", "fc00::/7", "ff00::/8"],
            ),
        )
        _, v6 = generate_iptables_rules(nf)
        ks_idx = v6.index("ip6tables -A OUTPUT -j BUI_KILLSWITCH")
        ns_idx = v6.index("ip6tables -A OUTPUT -p icmpv6 --icmpv6-type neighbor-solicitation -j ACCEPT")
        na_idx = v6.index("ip6tables -A OUTPUT -p icmpv6 --icmpv6-type neighbor-advertisement -j ACCEPT")
        drop_ff_idx = v6.index("ip6tables -A OUTPUT -d ff00::/8 -j DROP")
        drop_fe_idx = v6.index("ip6tables -A OUTPUT -d fe80::/10 -j DROP")
        assert ks_idx < ns_idx < na_idx < min(drop_ff_idx, drop_fe_idx)

        wl_nf = NetworkFilter(
            hostname_filter=HostnameFilter(mode=FilterMode.WHITELIST, hosts=["example.com"]),
        )
        _, v6_wl = generate_iptables_rules(wl_nf)
        assert v6_wl.index("ip6tables -A OUTPUT -p icmpv6 --icmpv6-type neighbor-solicitation -j ACCEPT") < v6_wl.index("ip6tables -A OUTPUT -j DROP")
        assert v6_wl.index("ip6tables -A OUTPUT -p icmpv6 --icmpv6-type neighbor-advertisement -j ACCEPT") < v6_wl.index("ip6tables -A OUTPUT -j DROP")

    def test_host_lan_discovery_static_routes_warnings_and_summary_parity(self):
        """Regression (#195, #196): static/boot routes included, missing ip warns, summary matches predicate."""
        import json
        from unittest.mock import patch

        from bui.core.model.network_filter import NetworkMode
        from bui.core.model.sections import NetworkConfig
        from bui.core.model.serializers import network_to_summary
        from bui.core.net.utils import _parse_ip_route_json, discover_host_and_lan_cidrs_with_status

        routes_json = json.dumps([
            {"dst": "fd12:3456::/64", "dev": "wg0", "protocol": "static"},
            {"dst": "2001:db8:2::/64", "dev": "tun0", "protocol": "boot"},
            {"dst": "default", "gateway": "fe80::1", "dev": "eth0"},
        ])
        _, v6 = _parse_ip_route_json(routes_json, ipv6=True)
        assert [str(n) for n in v6] == ["fd12:3456::/64", "2001:db8:2::/64"]

        with patch("bui.core.net.utils.shutil.which", return_value=None):
            cidrs, warnings = discover_host_and_lan_cidrs_with_status()
        assert cidrs == []
        assert warnings and "not found" in warnings[0]

        # Non-private custom blacklist must NOT claim automatic host/LAN blocking
        net_cfg = NetworkConfig(share_net=True, network_mode="filter", ip_mode="blacklist", ip_cidrs=["192.0.2.0/24"])
        nf_custom = NetworkFilter(
            mode=NetworkMode.FILTER,
            ip_filter=IPFilter(mode=FilterMode.BLACKLIST, cidrs=["192.0.2.0/24"]),
        )
        summary_custom = network_to_summary(net_cfg, nf_custom)
        assert summary_custom is not None and "auto-blocked" not in summary_custom

        nf_priv = NetworkFilter(
            mode=NetworkMode.FILTER,
            ip_filter=IPFilter(mode=FilterMode.BLACKLIST, cidrs=["10.0.0.0/8"]),
        )
        summary_priv = network_to_summary(net_cfg, nf_priv)
        assert summary_priv is not None and "auto-blocked" in summary_priv


class TestGenerateInitScript:
    """Test generate_init_script function."""

    def test_returns_shell_script(self):
        """generate_init_script returns a shell script."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.WHITELIST,
                cidrs=["10.0.0.0/8"],
            ),
        )
        script = generate_init_script(nf, "/usr/bin/iptables", "/usr/bin/ip6tables", is_multicall=False)
        assert "/usr/bin/iptables" in script

    def test_includes_ipv6_rules(self):
        """Script includes ip6tables rules."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.WHITELIST,
                cidrs=["2001:db8::/32"],
            ),
        )
        script = generate_init_script(nf, "/usr/bin/iptables", "/usr/bin/ip6tables", is_multicall=False)
        assert "/usr/bin/ip6tables" in script

    def test_multicall_binary_invocation(self):
        """Multi-call binary is invoked correctly."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.WHITELIST,
                cidrs=["10.0.0.0/8"],
            ),
        )
        script = generate_init_script(nf, "/usr/bin/xtables-nft-multi", "/usr/bin/xtables-nft-multi", is_multicall=True)
        assert "/usr/bin/xtables-nft-multi iptables" in script
        assert "/usr/bin/xtables-nft-multi ip6tables" in script


class TestGeneratePastaArgs:
    """Test generate_pasta_args function."""

    def test_basic_args(self):
        """generate_pasta_args returns basic arguments and disables pasta auto port-forwarding."""
        nf = NetworkFilter()
        args = generate_pasta_args(nf)
        assert args[0] == "pasta"
        assert "--config-net" in args
        assert "--quiet" in args
        # Explicitly disable pasta gateway->host-loopback translation
        ml_idx = args.index("--map-host-loopback")
        assert args[ml_idx + 1] == "none"
        # Spawn mode doesn't use --netns
        assert "--netns" not in args
        # Explicit 'none' overrides pasta's 'auto' defaults for all 4 directions
        for flag in ("-t", "-u", "-T", "-U"):
            idx = args.index(flag)
            assert args[idx + 1] == "none"

    def test_port_forwarding(self):
        """Port forwards bind loopback by default, use port-scoped ,auto when supported, and support remapping."""
        from bui.core.net.utils import ExposePortSpec

        nf = NetworkFilter(
            port_forwarding=PortForwarding(
                expose_ports=[8080, "18080:3000", "0.0.0.0:9000:9000"],
                host_ports=[5432, 6379],
            ),
        )
        # Modern pasta (auto_expose=True): emits port-scoped ',auto' specs even if host port is busy
        args_auto = generate_pasta_args(
            nf,
            auto_expose=True,
            skip_expose_specs={ExposePortSpec(sandbox_port=8080, host_port=8080)},
        )
        assert "-t" in args_auto
        assert "127.0.0.1/8080,auto" in args_auto
        assert "127.0.0.1/18080:3000,auto" in args_auto
        assert "0.0.0.0/9000,auto" in args_auto
        # Host ports use -T
        assert "-T" in args_auto
        assert "5432" in args_auto
        assert "6379" in args_auto
        # UDP directions still explicitly disabled
        assert args_auto[args_auto.index("-u") + 1] == "none"
        assert args_auto[args_auto.index("-U") + 1] == "none"

        # Legacy pasta fallback (auto_expose=False): static specs, skipping busy host ports
        args_legacy = generate_pasta_args(
            nf,
            auto_expose=False,
            skip_expose_specs={ExposePortSpec(sandbox_port=8080, host_port=8080)},
        )
        assert "127.0.0.1/8080" not in args_legacy
        assert "127.0.0.1/18080:3000" in args_legacy
        assert "0.0.0.0/9000" in args_legacy

        # If all ports are skipped on legacy pasta, fall back cleanly to '-t none'
        nf_single = NetworkFilter(port_forwarding=PortForwarding(expose_ports=[8080]))
        args_all_busy = generate_pasta_args(
            nf_single,
            auto_expose=False,
            skip_expose_specs={ExposePortSpec(sandbox_port=8080, host_port=8080)},
        )
        assert args_all_busy[args_all_busy.index("-t") + 1] == "none"

    def test_loopback_flag_included_in_non_audit_mode(self):
        """--host-lo-to-ns-lo is always enabled in non-audit mode."""
        nf = NetworkFilter()
        args = generate_pasta_args(nf)
        assert "--host-lo-to-ns-lo" in args

    def test_audit_mode_omits_loopback_flag_due_to_no_splice(self, tmp_path):
        """--host-lo-to-ns-lo is incompatible with --no-splice in audit mode."""
        from bui.core.model.network_filter import NetworkMode

        nf = NetworkFilter(mode=NetworkMode.AUDIT)
        args = generate_pasta_args(nf, pcap_path=tmp_path / "out.pcap")
        assert "--no-splice" in args
        assert "--host-lo-to-ns-lo" not in args


class TestExposePortSpecAndIptablesHardening:
    """Tests for T20 expose-port parsing and iptables reply/mark rules."""

    def test_parse_expose_port_spec_variants(self):
        from bui.core.net import parse_expose_port_spec

        s1 = parse_expose_port_spec(8080)
        assert (s1.bind_addr, s1.host_port, s1.sandbox_port) == ("127.0.0.1", 8080, 8080)
        assert s1.to_config_value() == 8080
        assert s1.to_pasta_spec() == "127.0.0.1/8080"

        s2 = parse_expose_port_spec("18080:5173")
        assert (s2.bind_addr, s2.host_port, s2.sandbox_port) == ("127.0.0.1", 18080, 5173)
        assert s2.to_config_value() == "18080:5173"
        assert s2.to_pasta_spec() == "127.0.0.1/18080:5173"

        s3 = parse_expose_port_spec("0.0.0.0:8080:3000")
        assert (s3.bind_addr, s3.host_port, s3.sandbox_port) == ("0.0.0.0", 8080, 3000)
        assert s3.to_config_value() == "0.0.0.0:8080:3000"
        assert s3.to_pasta_spec() == "0.0.0.0/8080:3000"

        s4 = parse_expose_port_spec("[::1]:8443:443")
        assert (s4.bind_addr, s4.host_port, s4.sandbox_port) == ("::1", 8443, 443)
        assert s4.to_config_value() == "[::1]:8443:443"
        assert s4.to_pasta_spec() == "::1/8443:443"

        for bad in (0, 70000, "", "abc", "999.1.1.1:80", "1:2:3:4", True):
            with pytest.raises(ValueError):
                parse_expose_port_spec(bad)  # type: ignore[arg-type]

    def test_iptables_allows_established_replies_mark_and_host_ports_before_loopback_drop(self):
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["127.0.0.0/8", "::1/128", "192.168.0.0/16"],
            ),
            port_forwarding=PortForwarding(expose_ports=[5173], host_ports=[5432]),
        )
        v4, v6 = generate_iptables_rules(nf)
        mark_idx = v4.index("iptables -A OUTPUT -m mark --mark 0x54 -j ACCEPT")
        hport_idx = v4.index("iptables -A OUTPUT -o lo -p tcp --dport 5432 -j ACCEPT")
        drop_lan_idx = v4.index("iptables -A OUTPUT -d 192.168.0.0/16 -j DROP")
        est_idx = v4.index("iptables -A OUTPUT -d 127.0.0.0/8 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
        drop_lo_idx = v4.index("iptables -A OUTPUT -d 127.0.0.0/8 -j DROP")
        # Non-loopback blacklist DROPs precede ESTABLISHED,RELATED (#193), while loopback
        # established replies survive 127.0.0.0/8 DROP for exposed sandbox servers.
        assert mark_idx < hport_idx < drop_lan_idx < est_idx < drop_lo_idx
        assert "ip6tables -A OUTPUT -d ::1/128 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" in v6
        assert "ip6tables -A OUTPUT -m mark --mark 0x54 -j ACCEPT" in v6
        assert "ip6tables -A OUTPUT -o lo -p tcp --dport 5432 -j ACCEPT" in v6


class TestGetPastaStatus:
    """Test get_pasta_status function."""

    @patch("bui.core.net.pasta_install.check_pasta")
    def test_installed(self, mock_check):
        """Returns installed status when installed."""
        mock_check.return_value = True
        installed, message = get_pasta_status()
        assert installed is True
        assert "installed" in message

    @patch("bui.core.net.pasta_install.check_pasta")
    @patch("bui.core.net.pasta_install.get_install_instructions")
    def test_not_installed(self, mock_instructions, mock_check):
        """Returns install instructions when not installed."""
        mock_check.return_value = False
        mock_instructions.return_value = "sudo apt install passt"
        installed, message = get_pasta_status()
        assert installed is False
        assert "apt" in message


class TestIptablesRuleOrdering:
    """Test iptables rule ordering for correct filtering behavior.

    Rule ordering is critical for iptables. Rules are processed in order,
    and the first matching rule wins. These tests verify that:
    1. DROP rules come before general ACCEPT rules for blocked addresses
    2. DNS port 53 exceptions come before DROP rules
    3. Loopback accept is conditional on not blocking loopback
    """

    def test_loopback_drop_before_loopback_accept(self):
        """When blocking 127.0.0.0/8, DROP must come before any loopback ACCEPT.

        This is the key fix for the 'ping localhost' bug where the order was wrong.
        """
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["127.0.0.0/8"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)

        # Find the DROP rule for 127.0.0.0/8
        drop_idx = None
        for i, rule in enumerate(v4):
            if "-d 127.0.0.0/8" in rule and "-j DROP" in rule:
                drop_idx = i
                break

        # Find any general loopback OUTPUT accept
        loopback_accept_idx = None
        for i, rule in enumerate(v4):
            if "-o lo" in rule and "-j ACCEPT" in rule and "--dport" not in rule:
                loopback_accept_idx = i
                break

        # DROP must exist
        assert drop_idx is not None, "DROP rule for 127.0.0.0/8 should exist"

        # If there's a general loopback accept, it must come AFTER the DROP
        # (But actually, when blocking loopback, there should be NO general accept)
        if loopback_accept_idx is not None:
            assert drop_idx < loopback_accept_idx, \
                "DROP 127.0.0.0/8 must come before general loopback ACCEPT"

    def test_no_general_loopback_accept_when_blocking_loopback(self):
        """When blocking 127.0.0.0/8, no general loopback OUTPUT accept should exist."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["127.0.0.0/8"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)

        # Should NOT have a general loopback OUTPUT accept (without port restriction)
        general_loopback_accepts = [
            r for r in v4
            if "-o lo" in r and "-j ACCEPT" in r and "--dport" not in r
        ]
        assert len(general_loopback_accepts) == 0, \
            "No general loopback ACCEPT when blocking 127.0.0.0/8"

    def test_loopback_input_always_allowed(self):
        """Loopback INPUT is always allowed (for responses)."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["127.0.0.0/8"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)

        # INPUT -i lo should always be present
        input_rules = [r for r in v4 if "-i lo" in r and "-j ACCEPT" in r]
        assert len(input_rules) > 0, "Loopback INPUT accept should always exist"

    def test_dns_port_53_before_loopback_drop_when_dns_proxy(self):
        """DNS port 53 rules come before loopback DROP when DNS proxy is active."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["127.0.0.0/8"],
            ),
            hostname_filter=HostnameFilter(
                mode=FilterMode.WHITELIST,  # Triggers DNS proxy
                hosts=["example.com"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)

        # Find DNS port 53 rule
        dns_idx = None
        for i, rule in enumerate(v4):
            if "--dport 53" in rule and "-j ACCEPT" in rule:
                dns_idx = i
                break

        # Find DROP rule for 127.0.0.0/8
        drop_idx = None
        for i, rule in enumerate(v4):
            if "-d 127.0.0.0/8" in rule and "-j DROP" in rule:
                drop_idx = i
                break

        assert dns_idx is not None, "DNS port 53 rule should exist when DNS proxy active"
        assert drop_idx is not None, "DROP rule should exist"
        assert dns_idx < drop_idx, "DNS port 53 ACCEPT must come before loopback DROP"

    def test_ipv6_loopback_drop_before_accept(self):
        """IPv6 ::1/128 DROP must come before general loopback accept."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["::1/128"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)

        # Should NOT have general loopback OUTPUT accept for IPv6
        general_loopback_accepts = [
            r for r in v6
            if "-o lo" in r and "-j ACCEPT" in r and "--dport" not in r
        ]
        assert len(general_loopback_accepts) == 0, \
            "No general loopback ACCEPT when blocking ::1/128"

    def test_multiple_blacklist_cidrs_all_before_loopback_accept(self):
        """All blacklist DROP rules come before any general loopback accept."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)

        # Find all DROP rules
        drop_indices = [
            i for i, rule in enumerate(v4)
            if "-j DROP" in rule and "-d" in rule
        ]

        # Find general loopback accept
        loopback_accept_idx = None
        for i, rule in enumerate(v4):
            if "-o lo" in rule and "-j ACCEPT" in rule and "--dport" not in rule:
                loopback_accept_idx = i
                break

        # All DROP rules should come before loopback accept (if it exists)
        if loopback_accept_idx is not None:
            for drop_idx in drop_indices:
                assert drop_idx < loopback_accept_idx, \
                    f"DROP rule at {drop_idx} should come before loopback ACCEPT at {loopback_accept_idx}"

    def test_whitelist_mode_drop_all_at_end(self):
        """Whitelist mode has DROP all at the end."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.WHITELIST,
                cidrs=["8.8.8.8"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)

        # Last rule should be DROP all (no -d)
        drop_all_rules = [r for r in v4 if "-j DROP" in r and "-d" not in r]
        assert len(drop_all_rules) > 0, "Whitelist mode should have DROP all"

        # It should be at the end
        last_rule = v4[-1]
        assert "-j DROP" in last_rule and "-d" not in last_rule, \
            "DROP all should be the last rule"

    def test_blacklist_with_loopback_has_correct_rule_sequence(self):
        """Full test of rule sequence when blocking loopback."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["127.0.0.0/8", "10.0.0.0/8"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)

        # Expected sequence:
        # 1. INPUT -i lo -j ACCEPT (always first for responses)
        # 2. DROP rules for blacklisted CIDRs
        # 3. NO general loopback OUTPUT accept (because 127.0.0.0/8 is blocked)

        # First rule should be INPUT loopback accept
        assert "INPUT" in v4[0] and "BUI_KILLSWITCH" in v4[0]
        assert "-i lo" in v4[1] and "INPUT" in v4[1]

        # Should have DROP for 127.0.0.0/8
        assert any("-d 127.0.0.0/8 -j DROP" in r for r in v4)

        # Should have DROP for 10.0.0.0/8
        assert any("-d 10.0.0.0/8 -j DROP" in r for r in v4)

        # Should NOT have general OUTPUT loopback accept
        general_lo_accept = [
            r for r in v4
            if "OUTPUT" in r and "-o lo" in r and "-j ACCEPT" in r and "--dport" not in r
        ]
        assert len(general_lo_accept) == 0

    def test_non_loopback_blacklist_allows_loopback(self):
        """Blacklist that doesn't include loopback should allow loopback."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["10.0.0.0/8", "192.168.0.0/16"],  # No 127.x.x.x
            ),
        )
        v4, v6 = generate_iptables_rules(nf)

        # Should have general loopback OUTPUT accept
        general_lo_accept = [
            r for r in v4
            if "-o lo" in r and "-j ACCEPT" in r and "--dport" not in r
        ]
        assert len(general_lo_accept) > 0, \
            "Should have loopback accept when not blocking loopback"

    def test_partial_loopback_block_still_blocks(self):
        """Blocking 127.0.0.1 (not /8) should still prevent general loopback accept."""
        nf = NetworkFilter(
            ip_filter=IPFilter(
                mode=FilterMode.BLACKLIST,
                cidrs=["127.0.0.1"],
            ),
        )
        v4, v6 = generate_iptables_rules(nf)

        # Should NOT have general loopback OUTPUT accept
        general_lo_accept = [
            r for r in v4
            if "-o lo" in r and "-j ACCEPT" in r and "--dport" not in r
        ]
        assert len(general_lo_accept) == 0, \
            "No general loopback accept when blocking any 127.x.x.x"

    def test_loopback_cidr_ranges_detected(self):
        """Various loopback CIDR ranges should all block loopback accept."""
        # Test multiple CIDR notations that overlap with loopback
        test_cases = [
            "127.0.0.0/8",    # Full loopback range
            "127.0.0.0/24",   # Partial range
            "127.0.0.0/16",   # Another partial range
            "127.0.0.1",      # Single IP
            "127.255.255.255",  # Last IP in range
        ]
        for cidr in test_cases:
            nf = NetworkFilter(
                ip_filter=IPFilter(
                    mode=FilterMode.BLACKLIST,
                    cidrs=[cidr],
                ),
            )
            v4, v6 = generate_iptables_rules(nf)

            general_lo_accept = [
                r for r in v4
                if "-o lo" in r and "-j ACCEPT" in r and "--dport" not in r
            ]
            assert len(general_lo_accept) == 0, \
                f"CIDR {cidr} should block general loopback accept"


class TestLoopbackOverlapDetection:
    """Tests for CIDR overlap detection helper functions."""

    def test_overlaps_loopback_v4_full_range(self):
        """Full loopback range overlaps."""
        assert _overlaps_loopback_v4("127.0.0.0/8") is True

    def test_overlaps_loopback_v4_partial_ranges(self):
        """Partial loopback ranges overlap."""
        assert _overlaps_loopback_v4("127.0.0.0/24") is True
        assert _overlaps_loopback_v4("127.0.0.0/16") is True
        assert _overlaps_loopback_v4("127.128.0.0/16") is True

    def test_overlaps_loopback_v4_single_ips(self):
        """Single loopback IPs overlap."""
        assert _overlaps_loopback_v4("127.0.0.1") is True
        assert _overlaps_loopback_v4("127.255.255.255") is True
        assert _overlaps_loopback_v4("127.0.0.0") is True

    def test_overlaps_loopback_v4_non_loopback(self):
        """Non-loopback addresses don't overlap."""
        assert _overlaps_loopback_v4("10.0.0.0/8") is False
        assert _overlaps_loopback_v4("192.168.1.1") is False
        assert _overlaps_loopback_v4("0.0.0.0/0") is True  # /0 contains everything

    def test_overlaps_loopback_v4_edge_cases(self):
        """Edge cases for loopback detection."""
        # 126.x.x.x is not loopback
        assert _overlaps_loopback_v4("126.255.255.255") is False
        # 128.x.x.x is not loopback
        assert _overlaps_loopback_v4("128.0.0.0") is False

    def test_overlaps_loopback_v4_invalid_input(self):
        """Invalid input returns False."""
        assert _overlaps_loopback_v4("not-an-ip") is False
        assert _overlaps_loopback_v4("") is False

    def test_overlaps_loopback_v6_exact(self):
        """IPv6 loopback exact match."""
        assert _overlaps_loopback_v6("::1") is True
        assert _overlaps_loopback_v6("::1/128") is True

    def test_overlaps_loopback_v6_containing_ranges(self):
        """IPv6 ranges containing loopback."""
        assert _overlaps_loopback_v6("::/0") is True  # All IPv6
        assert _overlaps_loopback_v6("::0/64") is True

    def test_overlaps_loopback_v6_non_loopback(self):
        """Non-loopback IPv6 addresses don't overlap."""
        assert _overlaps_loopback_v6("::2") is False
        assert _overlaps_loopback_v6("fe80::/10") is False
        assert _overlaps_loopback_v6("2001:db8::1") is False

    def test_overlaps_loopback_v6_invalid_input(self):
        """Invalid IPv6 input returns False."""
        assert _overlaps_loopback_v6("not-an-ip") is False
        assert _overlaps_loopback_v6("127.0.0.1") is False  # IPv4 in v6 function


class TestDiscoveryWarningsInQuietMode:
    """#195: host/LAN CIDR discovery failures remain visible in quiet mode and detached logs."""

    @pytest.mark.parametrize("quiet", [False, True])
    def test_filter_mode_warns_on_discovery_failure_even_when_quiet(self, tmp_path, capsys, quiet):
        from unittest.mock import patch

        from bui.core.model import FilterMode, IPFilter, NetworkFilter, NetworkMode, SandboxConfig
        from bui.core.net import pasta_exec

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.network_mode = "filter"
        cfg.network.ip_mode = "blacklist"
        cfg.network.ip_cidrs = ["10.0.0.0/8"]
        captured_details: list[str] = []

        def _fake_detached(*args, **kwargs):
            captured_details.extend(kwargs.get("log_details") or ())
            return 0

        with (
            patch(
                "bui.core.net.utils.discover_host_and_lan_cidrs_with_status",
                return_value=([], ["host/LAN route discovery unavailable (ip not found)"]),
            ),
            patch.object(
                pasta_exec,
                "validate_filtering_requirements",
                return_value=("/sbin/iptables", "/sbin/ip6tables", False),
            ),
            patch.object(pasta_exec, "create_wrapper_script", return_value=tmp_path / "wrap.sh"),
            patch.object(pasta_exec, "pasta_supports_scoped_auto", return_value=False),
            patch.object(pasta_exec, "_check_port_availability", return_value=set()),
            patch.object(pasta_exec, "_run_pasta_detached", side_effect=_fake_detached),
        ):
            rc = pasta_exec.execute_with_pasta(
                cfg,
                None,
                lambda c, fm: ["bwrap", "--", "/bin/true"],
                detach=True,
                quiet=quiet,
                log_path=tmp_path / "launch.log",
            )
        assert rc == 0
        err = capsys.readouterr().err
        assert "host/LAN route discovery unavailable" in err
        assert any("host/LAN route discovery unavailable" in line for line in captured_details)

    @pytest.mark.parametrize("quiet", [False, True])
    def test_audit_mode_warns_on_discovery_failure_even_when_quiet(self, capsys, quiet):
        from unittest.mock import patch

        from bui.core.net.pasta_exec import _build_audit_baseline_filter

        recorded: list[str] = []
        with patch(
            "bui.core.net.utils.discover_host_and_lan_cidrs_with_status",
            return_value=([], ["host/LAN address discovery unavailable"]),
        ):
            _build_audit_baseline_filter(quiet=quiet, warnings_out=recorded)

        err = capsys.readouterr().err
        assert "host/LAN address discovery unavailable" in err
        assert recorded == ["host/LAN address discovery unavailable"]

    def test_successful_empty_discovery_emits_no_warning(self, tmp_path, capsys):
        from unittest.mock import patch

        from bui.core.model import FilterMode, IPFilter, NetworkFilter, NetworkMode, SandboxConfig
        from bui.core.net import pasta_exec

        cfg = SandboxConfig(command=["/bin/true"])
        cfg.network.network_mode = "filter"
        cfg.network.ip_mode = "blacklist"
        cfg.network.ip_cidrs = ["10.0.0.0/8"]
        captured_details: list[str] = []
        audit_warnings: list[str] = []

        def _fake_detached(*args, **kwargs):
            captured_details.extend(kwargs.get("log_details") or ())
            return 0

        with (
            patch(
                "bui.core.net.utils.discover_host_and_lan_cidrs_with_status",
                return_value=([], []),
            ),
            patch.object(
                pasta_exec,
                "validate_filtering_requirements",
                return_value=("/sbin/iptables", "/sbin/ip6tables", False),
            ),
            patch.object(pasta_exec, "create_wrapper_script", return_value=tmp_path / "wrap.sh"),
            patch.object(pasta_exec, "pasta_supports_scoped_auto", return_value=False),
            patch.object(pasta_exec, "_check_port_availability", return_value=set()),
            patch.object(pasta_exec, "_run_pasta_detached", side_effect=_fake_detached),
        ):
            rc = pasta_exec.execute_with_pasta(
                cfg,
                None,
                lambda c, fm: ["bwrap", "--", "/bin/true"],
                detach=True,
                quiet=True,
                log_path=tmp_path / "launch.log",
            )
            pasta_exec._build_audit_baseline_filter(quiet=True, warnings_out=audit_warnings)

        assert rc == 0
        assert capsys.readouterr().err == ""
        assert captured_details == []
        assert audit_warnings == []
