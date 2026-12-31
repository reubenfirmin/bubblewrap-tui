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
import json
import subprocess
from unittest.mock import patch
from bui.core.net.utils import _parse_ip_route_json, discover_host_and_lan_cidrs_with_status
from bui.core.compartments.apply import apply_compartment_to_config
from bui.core.compartments.model import Compartment, CompartmentValidationError, NetworkOverrides
from bui.core.compartments.storage import create_compartment
from bui.core.default_profiles import build_starter_profiles
from bui.core.model import FilterMode, SandboxConfig
from bui.core.net.dns_proxy_script import DnsProxy
from bui.core.net.iptables import generate_init_script
from bui.core.profiles import Profile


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
        hport_idx = v4.index("iptables -A OUTPUT -o lo -d 127.0.0.1/32 -p tcp --dport 5432 -j ACCEPT")
        drop_lan_idx = v4.index("iptables -A OUTPUT -d 192.168.0.0/16 -j DROP")
        est_idx = v4.index("iptables -A OUTPUT -d 127.0.0.0/8 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
        drop_lo_idx = v4.index("iptables -A OUTPUT -d 127.0.0.0/8 -j DROP")
        # Non-loopback blacklist DROPs precede ESTABLISHED,RELATED (#193), while loopback
        # established replies survive 127.0.0.0/8 DROP for exposed sandbox servers.
        assert mark_idx < hport_idx < drop_lan_idx < est_idx < drop_lo_idx
        assert "ip6tables -A OUTPUT -d ::1/128 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" in v6
        assert "ip6tables -A OUTPUT -m mark --mark 0x54 -j ACCEPT" in v6
        assert "ip6tables -A OUTPUT -o lo -d ::1/128 -p tcp --dport 5432 -j ACCEPT" in v6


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
            spec = kwargs.get("detach_spec")
            if spec is not None and getattr(spec, "log_details", None):
                captured_details.extend(spec.log_details)
            captured_details.extend(kwargs.get("extra_log_details") or ())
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
            patch.object(pasta_exec, "create_launch_plan", return_value=tmp_path / "launch.json"),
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
            spec = kwargs.get("detach_spec")
            if spec is not None and getattr(spec, "log_details", None):
                captured_details.extend(spec.log_details)
            captured_details.extend(kwargs.get("extra_log_details") or ())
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
            patch.object(pasta_exec, "create_launch_plan", return_value=tmp_path / "launch.json"),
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


# ---------------------------------------------------------------------------
# VPN and tunnel route discovery (#252)
# ---------------------------------------------------------------------------


class TestVpnAndTunnelRouteDiscovery:
    """#252: Preserve on-link VPN/tunnel routes with and without iproute2 -d fields."""

    def test_parse_ip_route_json_handles_wg_quick_with_and_without_d_fields(self):
        # Output from `ip -4 -j route show` (omits default scope=global & protocol=boot)
        raw_v4_no_d = json.dumps([
            {"dst": "203.0.113.0/24", "dev": "wg0", "flags": []},
            {"dst": "198.51.100.0/24", "dev": "tun0", "flags": []},
            {"dst": "192.0.2.0/24", "gateway": "192.168.1.1", "dev": "eth0"},
            {"dst": "default", "gateway": "192.168.1.1", "dev": "eth0"},
        ])
        v4_no_d, _ = _parse_ip_route_json(raw_v4_no_d, ipv6=False)
        assert [str(n) for n in v4_no_d] == ["203.0.113.0/24", "198.51.100.0/24"]

        # Output from `ip -4 -d -j route show` (explicit type/protocol/scope)
        raw_v4_with_d = json.dumps([
            {"type": "unicast", "dst": "203.0.113.0/24", "dev": "wg0", "protocol": "boot", "scope": "global", "flags": []},
            {"type": "unicast", "dst": "198.51.100.0/24", "dev": "tun0", "protocol": "static", "scope": "global"},
            {"type": "blackhole", "dst": "198.18.0.0/16", "dev": "eth0", "protocol": "boot", "scope": "global"},
            {"type": "unreachable", "dst": "198.19.0.0/16", "dev": "eth0", "protocol": "boot", "scope": "global"},
            {"type": "unicast", "dst": "10.99.0.0/24", "dev": "eth0", "protocol": "kernel", "scope": "host"},
            {"type": "unicast", "dst": "10.88.0.0/24", "dev": "eth0", "nexthops": [{"gateway": "10.0.0.1"}]},
        ])
        v4_with_d, _ = _parse_ip_route_json(raw_v4_with_d, ipv6=False)
        assert [str(n) for n in v4_with_d] == ["203.0.113.0/24", "198.51.100.0/24"]

        # IPv6 tunnel without explicit scope/protocol
        raw_v6 = json.dumps([
            {"dst": "2606:2800:220::/64", "dev": "wg0", "flags": []},
            {"type": "unicast", "dst": "fd42::/64", "dev": "tun0", "protocol": "boot", "scope": "global"},
            {"type": "prohibit", "dst": "2606:2800:221::/64", "dev": "wg0", "protocol": "boot", "scope": "global"},
        ])
        _, v6 = _parse_ip_route_json(raw_v6, ipv6=True)
        assert [str(n) for n in v6] == ["2606:2800:220::/64", "fd42::/64"]

    def test_discover_passes_detail_flag_to_ip_route(self):
        seen_cmds: list[list[str]] = []

        class _FakeProc:
            def __init__(self, cmd):
                seen_cmds.append(list(cmd))
                self.returncode = 0

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def communicate(self, timeout=None):
                return ("[]", "")

        with (
            patch("bui.core.net.utils.shutil.which", return_value="/sbin/ip"),
            patch("bui.core.net.utils.subprocess.Popen", side_effect=lambda cmd, **_kw: _FakeProc(cmd)),
        ):
            cidrs, warnings = discover_host_and_lan_cidrs_with_status()
        assert cidrs == []
        assert warnings == []
        assert ["/sbin/ip", "-4", "-d", "-j", "route", "show", "table", "all"] in seen_cmds
        assert ["/sbin/ip", "-6", "-d", "-j", "route", "show", "table", "all"] in seen_cmds


# ---------------------------------------------------------------------------
# #216: Network mode inversion protection and loopback rules
# ---------------------------------------------------------------------------


class TestNetworkModeInversionProtection:
    """#216: Switching blacklist <-> whitelist never converts denials into grants."""

    def test_cidr_blacklist_to_whitelist_requires_replace_cidrs(self, untrusted_config, tmp_path):
        comp = Compartment(
            name="inv-ip",
            policy="untrusted",
            network=NetworkOverrides(ip_mode="whitelist", extra_cidrs=["198.51.100.1/32"]),
        )
        with pytest.raises(CompartmentValidationError, match="replace_cidrs=True"):
            apply_compartment_to_config(untrusted_config, comp, base_dir=tmp_path)

        # Explicit replacement drops ALL 23 inherited private/LAN/metadata blacklist CIDRs
        comp_ok = Compartment(
            name="inv-ip",
            policy="untrusted",
            network=NetworkOverrides(
                ip_mode="whitelist",
                extra_cidrs=["198.51.100.1/32"],
                replace_cidrs=True,
            ),
        )
        apply_compartment_to_config(untrusted_config, comp_ok, base_dir=tmp_path)
        assert untrusted_config.network.ip_mode == "whitelist"
        assert untrusted_config.network.ip_cidrs == ["198.51.100.1/32"]
        script = generate_init_script(
            untrusted_config.network_filter,
            "/sbin/iptables",
            "/sbin/ip6tables",
            False,
        )
        assert "-d 198.51.100.1/32 -j ACCEPT" in script
        assert "-d 10.0.0.0/8 -j ACCEPT" not in script
        assert "-d 169.254.0.0/16 -j ACCEPT" not in script
        assert "-d fc00::/7 -j ACCEPT" not in script

    def test_cidr_whitelist_to_blacklist_and_roundtrip_validation(self, tmp_path):
        wl_cfg = SandboxConfig(command=["true"])
        wl_cfg.network.share_net = True
        wl_cfg.network.network_mode = "filter"
        wl_cfg.network.ip_mode = "whitelist"
        wl_cfg.network.ip_cidrs = ["198.51.100.1/32"]

        comp = Compartment(
            name="wl-to-bl",
            policy="custom",
            network=NetworkOverrides(ip_mode="blacklist", extra_cidrs=["10.0.0.0/8"]),
        )
        with pytest.raises(CompartmentValidationError, match="replace_cidrs=True"):
            apply_compartment_to_config(wl_cfg, comp, base_dir=tmp_path)

        # Round-trip replace_cidrs through JSON serialization & reject non-bool
        ov = NetworkOverrides(ip_mode="whitelist", replace_cidrs=True, extra_cidrs=[])
        assert NetworkOverrides.from_dict(ov.to_dict()).replace_cidrs is True
        with pytest.raises(CompartmentValidationError, match="replace_cidrs"):
            NetworkOverrides.from_dict({"replace_cidrs": "true"})

    def test_hostname_mode_inversions_and_dns_proxy_policy(self, tmp_path):
        bl_cfg = SandboxConfig(command=["true"])
        bl_cfg.network.share_net = True
        bl_cfg.network.network_mode = "filter"
        bl_cfg.network.hostname_mode = "blacklist"
        bl_cfg.network.hostname_hosts = ["evil.example"]

        # Blacklist -> whitelist without replace_hosts raises
        comp_bad = Compartment(
            name="inv-dns",
            policy="custom",
            network=NetworkOverrides(hostname_mode="whitelist", extra_hosts=["good.example"]),
        )
        with pytest.raises(CompartmentValidationError, match="replace_hosts=True"):
            apply_compartment_to_config(bl_cfg, comp_bad, base_dir=tmp_path)

        # Blacklist -> whitelist WITH replace_hosts=True drops evil.example completely
        comp_good = Compartment(
            name="inv-dns",
            policy="custom",
            network=NetworkOverrides(
                hostname_mode="whitelist",
                extra_hosts=["good.example"],
                replace_hosts=True,
            ),
        )
        apply_compartment_to_config(bl_cfg, comp_good, base_dir=tmp_path)
        assert bl_cfg.network.hostname_mode == "whitelist"
        assert bl_cfg.network.hostname_hosts == ["good.example"]
        proxy = DnsProxy(
            upstream_dns="1.1.1.1",
            mode=bl_cfg.network.hostname_mode,
            hosts=bl_cfg.network.hostname_hosts,
        )
        assert proxy._should_block_locked("evil.example") is True
        assert proxy._should_block_locked("good.example") is False

        # Intentional empty replacement list works cleanly
        empty_cfg = SandboxConfig(command=["true"])
        empty_cfg.network.hostname_mode = "blacklist"
        empty_cfg.network.hostname_hosts = ["evil.example"]
        comp_empty = Compartment(
            name="inv-empty",
            policy="custom",
            network=NetworkOverrides(hostname_mode="whitelist", extra_hosts=[], replace_hosts=True),
        )
        apply_compartment_to_config(empty_cfg, comp_empty, base_dir=tmp_path)
        assert empty_cfg.network.hostname_hosts == []

        # Same-mode override stays additive
        add_cfg = SandboxConfig(command=["true"])
        add_cfg.network.hostname_mode = "blacklist"
        add_cfg.network.hostname_hosts = ["a.example"]
        comp_add = Compartment(
            name="add-same",
            policy="custom",
            network=NetworkOverrides(hostname_mode="blacklist", extra_hosts=["b.example"]),
        )
        apply_compartment_to_config(add_cfg, comp_add, base_dir=tmp_path)
        assert add_cfg.network.hostname_hosts == ["a.example", "b.example"]

    def test_profile_editor_clears_list_on_blacklist_whitelist_toggle(self):
        from bui.tui.ui.tabs.network import NetworkConfigTab

        cfg = SandboxConfig(command=["true"])
        cfg.network.share_net = True
        cfg.network.network_mode = "filter"
        cfg.network.ip_mode = "blacklist"
        cfg.network.ip_cidrs = ["10.0.0.0/8", "192.168.0.0/16"]
        cfg.network.hostname_mode = "blacklist"
        cfg.network.hostname_hosts = ["evil.example"]

        tab = NetworkConfigTab(cfg)
        tab.post_message = lambda _msg: True  # type: ignore[method-assign]
        tab._on_ip_mode_change("whitelist")
        assert cfg.network.ip_mode == "whitelist"
        assert cfg.network.ip_cidrs == []

        tab._on_hostname_mode_change("whitelist")
        assert cfg.network.hostname_mode == "whitelist"
        assert cfg.network.hostname_hosts == []

    def test_two_step_editor_transition_off_clears_inherited_lists(self):
        from bui.tui.ui.tabs.network import NetworkConfigTab

        for start_mode, end_mode in (("blacklist", "whitelist"), ("whitelist", "blacklist")):
            cfg = SandboxConfig(command=["true"])
            cfg.network.share_net = True
            cfg.network.network_mode = "filter"
            cfg.network.ip_mode = start_mode
            cfg.network.ip_cidrs = ["10.0.0.0/8", "fc00::/7"]
            cfg.network.hostname_mode = start_mode
            cfg.network.hostname_hosts = ["evil.example"]

            tab = NetworkConfigTab(cfg)
            tab.post_message = lambda _msg: True  # type: ignore[method-assign]
            tab._on_ip_mode_change("off")
            tab._on_ip_mode_change(end_mode)
            assert cfg.network.ip_mode == end_mode
            assert cfg.network.ip_cidrs == []

            tab._on_hostname_mode_change("off")
            tab._on_hostname_mode_change(end_mode)
            assert cfg.network.hostname_mode == end_mode
            assert cfg.network.hostname_hosts == []

    def test_off_base_with_nonempty_list_fails_closed_when_override_enables_mode(self, tmp_path):
        # Base policy in 'off' mode retaining stale CIDR/host entries
        cfg = SandboxConfig(command=["true"])
        cfg.network.ip_mode = "off"
        cfg.network.ip_cidrs = ["10.0.0.0/8"]
        cfg.network.hostname_mode = "off"
        cfg.network.hostname_hosts = ["evil.example"]

        comp_ip = Compartment(
            name="from-off-ip",
            policy="custom",
            network=NetworkOverrides(ip_mode="whitelist", extra_cidrs=["1.1.1.1/32"]),
        )
        with pytest.raises(CompartmentValidationError, match="replace_cidrs=True"):
            apply_compartment_to_config(cfg, comp_ip, base_dir=tmp_path)

        comp_host = Compartment(
            name="from-off-host",
            policy="custom",
            network=NetworkOverrides(hostname_mode="whitelist", extra_hosts=["good.example"]),
        )
        with pytest.raises(CompartmentValidationError, match="replace_hosts=True"):
            apply_compartment_to_config(cfg, comp_host, base_dir=tmp_path)

        # Explicit empty replacement clears stale lists cleanly
        comp_clear = Compartment(
            name="from-off-clear",
            policy="custom",
            network=NetworkOverrides(
                ip_mode="whitelist",
                extra_cidrs=[],
                replace_cidrs=True,
                hostname_mode="whitelist",
                extra_hosts=[],
                replace_hosts=True,
            ),
        )
        apply_compartment_to_config(cfg, comp_clear, base_dir=tmp_path)
        assert cfg.network.ip_mode == "whitelist"
        assert cfg.network.ip_cidrs == []
        assert cfg.network.hostname_mode == "whitelist"
        assert cfg.network.hostname_hosts == []

    def test_saved_override_policy_switch_blacklist_to_whitelist_fails_closed(self, tmp_path, monkeypatch):
        """Regression (#216): changing only base policy from blacklist to whitelist must not convert denials into grants."""
        from bui.core.compartments.storage import load_compartment, save_compartment
        from bui.core.net.dns_proxy_script import DnsProxy
        from bui.core.net.iptables import generate_init_script

        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(mode=0o700)
        comp_root = tmp_path / "compartments"

        bl_profile = SandboxConfig(command=["true"])
        bl_profile.network.share_net = True
        bl_profile.network.network_mode = "filter"
        bl_profile.network.ip_mode = "blacklist"
        bl_profile.network.hostname_mode = "blacklist"
        Profile(profiles_dir / "bl-base.json").save(bl_profile)

        wl_profile = SandboxConfig(command=["true"])
        wl_profile.network.share_net = True
        wl_profile.network.network_mode = "filter"
        wl_profile.network.ip_mode = "whitelist"
        wl_profile.network.hostname_mode = "whitelist"
        Profile(profiles_dir / "wl-base.json").save(wl_profile)

        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", profiles_dir)

        comp = create_compartment(
            "saved-roundtrip",
            policy="bl-base",
            network=NetworkOverrides(
                extra_cidrs=["10.0.0.0/8", "fc00::/7"],
                extra_hosts=["blocked.example"],
            ),
            base_dir=comp_root,
        )
        assert comp.network.extra_cidrs_mode == "blacklist"
        assert comp.network.extra_hosts_mode == "blacklist"

        # 1. Reload and apply against blacklist base -> DROP rules + DNS block
        reloaded = load_compartment("saved-roundtrip", base_dir=comp_root)
        cfg_bl, _ = Profile(profiles_dir / "bl-base.json").load(["true"])
        apply_compartment_to_config(cfg_bl, reloaded, base_dir=comp_root)
        script = generate_init_script(cfg_bl.network_filter, "/sbin/iptables", "/sbin/ip6tables", False)
        assert "-d 10.0.0.0/8 -j DROP" in script
        assert "-d fc00::/7 -j DROP" in script
        proxy = DnsProxy(
            upstream_dns="1.1.1.1",
            mode=cfg_bl.network.hostname_mode,
            hosts=cfg_bl.network.hostname_hosts,
        )
        assert proxy._should_block_locked("blocked.example") is True

        # 2. Switch ONLY compartment.policy to whitelist base, save, reload, apply -> MUST fail closed
        reloaded.policy = "wl-base"
        save_compartment(reloaded, base_dir=comp_root)
        reloaded2 = load_compartment("saved-roundtrip", base_dir=comp_root)
        assert reloaded2.network.extra_cidrs_mode == "blacklist"
        assert reloaded2.network.extra_hosts_mode == "blacklist"
        cfg_wl, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        with pytest.raises(CompartmentValidationError, match="replace_hosts=True"):
            apply_compartment_to_config(cfg_wl, reloaded2, base_dir=comp_root)

        # Also verify IPv4/IPv6 CIDR mismatch guard independently
        reloaded2.network.extra_hosts = []
        with pytest.raises(CompartmentValidationError, match="replace_cidrs=True"):
            apply_compartment_to_config(cfg_wl, reloaded2, base_dir=comp_root)

    def test_legacy_untagged_and_off_mode_saves_never_authorize_whitelist(self, tmp_path, monkeypatch):
        """Regression (#216): routine saves and policy switches must not promote legacy/off untagged entries to whitelist."""
        from bui.core.compartments.storage import load_compartment, save_compartment
        from bui.core.net.dns_proxy_script import DnsProxy
        from bui.core.net.iptables import generate_init_script

        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(mode=0o700)
        comp_root = tmp_path / "compartments"

        bl_profile = SandboxConfig(command=["true"])
        bl_profile.network.share_net = True
        bl_profile.network.network_mode = "filter"
        bl_profile.network.ip_mode = "blacklist"
        bl_profile.network.hostname_mode = "blacklist"
        Profile(profiles_dir / "bl-base.json").save(bl_profile)

        off_profile = SandboxConfig(command=["true"])
        off_profile.network.share_net = True
        off_profile.network.network_mode = "filter"
        off_profile.network.ip_mode = "off"
        off_profile.network.hostname_mode = "off"
        Profile(profiles_dir / "off-base.json").save(off_profile)

        wl_profile = SandboxConfig(command=["true"])
        wl_profile.network.share_net = True
        wl_profile.network.network_mode = "filter"
        wl_profile.network.ip_mode = "whitelist"
        wl_profile.network.hostname_mode = "whitelist"
        Profile(profiles_dir / "wl-base.json").save(wl_profile)

        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", profiles_dir)

        # Case 1: Legacy alpha1 compartment JSON (no extra_*_mode fields) saved under blacklist base
        legacy_dir = comp_root / "legacy-bl"
        legacy_dir.mkdir(parents=True, mode=0o700)
        (legacy_dir / "home").mkdir(mode=0o700)
        legacy_payload = {
            "name": "legacy-bl",
            "policy": "bl-base",
            "color": "blue",
            "disposable": False,
            "bound_dirs": [],
            "env_vars": {},
            "network": {
                "share_net": None,
                "network_mode": None,
                "hostname_mode": None,
                "extra_hosts": ["blocked.example"],
                "ip_mode": None,
                "extra_cidrs": ["10.0.0.0/8", "fc00::/7"],
                "allow_loopback": None,
                "expose_ports": [],
                "host_ports": [],
            },
            "dbus_talk": [],
            "dbus_own": [],
            "dbus_see": [],
            "description": "",
        }
        (legacy_dir / "compartment.json").write_text(json.dumps(legacy_payload), encoding="utf-8")

        legacy = load_compartment("legacy-bl", base_dir=comp_root)
        cfg_bl, _ = Profile(profiles_dir / "bl-base.json").load(["true"])
        apply_compartment_to_config(cfg_bl, legacy, base_dir=comp_root)
        script = generate_init_script(cfg_bl.network_filter, "/sbin/iptables", "/sbin/ip6tables", False)
        assert "-d 10.0.0.0/8 -j DROP" in script
        assert "-d fc00::/7 -j DROP" in script
        proxy = DnsProxy(
            upstream_dns="1.1.1.1",
            mode=cfg_bl.network.hostname_mode,
            hosts=cfg_bl.network.hostname_hosts,
        )
        assert proxy._should_block_locked("blocked.example") is True

        # Switch ONLY policy to whitelist, save, reload, apply -> MUST fail closed (never become ACCEPT/allow)
        legacy.policy = "wl-base"
        save_compartment(legacy, base_dir=comp_root)
        legacy_after = load_compartment("legacy-bl", base_dir=comp_root)
        assert legacy_after.network.extra_hosts_mode == "blacklist"
        assert legacy_after.network.extra_cidrs_mode == "blacklist"
        cfg_wl, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        with pytest.raises(CompartmentValidationError, match="replace_hosts=True"):
            apply_compartment_to_config(cfg_wl, legacy_after, base_dir=comp_root)
        legacy_after.network.extra_hosts = []
        with pytest.raises(CompartmentValidationError, match="replace_cidrs=True"):
            apply_compartment_to_config(cfg_wl, legacy_after, base_dir=comp_root)

        # Case 2: Additions saved while filtering was off -> switching to whitelist + save fails closed
        off_comp = create_compartment(
            "off-mode-comp",
            policy="off-base",
            network=NetworkOverrides(
                extra_hosts=["maybe-blocked.example"],
                extra_cidrs=["10.0.0.0/8"],
            ),
            base_dir=comp_root,
        )
        assert off_comp.network.extra_hosts_mode == "off"
        assert off_comp.network.extra_cidrs_mode == "off"
        off_comp.policy = "wl-base"
        save_compartment(off_comp, base_dir=comp_root)
        off_after = load_compartment("off-mode-comp", base_dir=comp_root)
        assert off_after.network.extra_hosts_mode == "off"
        assert off_after.network.extra_cidrs_mode == "off"
        cfg_wl2, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        with pytest.raises(CompartmentValidationError, match="replace_hosts=True"):
            apply_compartment_to_config(cfg_wl2, off_after, base_dir=comp_root)
        off_after.network.extra_hosts = []
        with pytest.raises(CompartmentValidationError, match="replace_cidrs=True"):
            apply_compartment_to_config(cfg_wl2, off_after, base_dir=comp_root)

        # Case 3: Routine save on a legacy untagged compartment already pointing at whitelist
        # must NOT retroactively stamp "whitelist"
        wl_legacy_dir = comp_root / "legacy-wl"
        wl_legacy_dir.mkdir(parents=True, mode=0o700)
        (wl_legacy_dir / "home").mkdir(mode=0o700)
        wl_legacy_payload = dict(legacy_payload, name="legacy-wl", policy="wl-base")
        (wl_legacy_dir / "compartment.json").write_text(json.dumps(wl_legacy_payload), encoding="utf-8")
        wl_legacy = load_compartment("legacy-wl", base_dir=comp_root)
        wl_legacy.color = "green"
        save_compartment(wl_legacy, base_dir=comp_root)
        wl_legacy_after = load_compartment("legacy-wl", base_dir=comp_root)
        assert wl_legacy_after.network.extra_hosts_mode is None
        assert wl_legacy_after.network.extra_cidrs_mode is None
        cfg_wl3, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        with pytest.raises(CompartmentValidationError, match="untagged saved extra_hosts"):
            apply_compartment_to_config(cfg_wl3, wl_legacy_after, base_dir=comp_root)

    def test_saved_replacement_list_policy_switch_fails_closed(self, tmp_path, monkeypatch):
        """Regression (#216): nonempty saved replace_hosts/replace_cidrs inheriting mode must not invert on policy switch."""
        from bui.core.compartments.storage import load_compartment, save_compartment
        from bui.core.net.dns_proxy_script import DnsProxy
        from bui.core.net.iptables import generate_init_script

        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(mode=0o700)
        comp_root = tmp_path / "compartments"

        bl_profile = SandboxConfig(command=["true"])
        bl_profile.network.share_net = True
        bl_profile.network.network_mode = "filter"
        bl_profile.network.ip_mode = "blacklist"
        bl_profile.network.hostname_mode = "blacklist"
        Profile(profiles_dir / "bl-base.json").save(bl_profile)

        wl_profile = SandboxConfig(command=["true"])
        wl_profile.network.share_net = True
        wl_profile.network.network_mode = "filter"
        wl_profile.network.ip_mode = "whitelist"
        wl_profile.network.hostname_mode = "whitelist"
        Profile(profiles_dir / "wl-base.json").save(wl_profile)

        monkeypatch.setattr("bui.core.profiles.BUI_PROFILES_DIR", profiles_dir)

        comp = create_compartment(
            "saved-replace",
            policy="bl-base",
            network=NetworkOverrides(
                replace_hosts=True,
                replace_cidrs=True,
                extra_hosts=["blocked.example"],
                extra_cidrs=["10.0.0.0/8", "fc00::/7"],
            ),
            base_dir=comp_root,
        )
        assert comp.network.extra_hosts_mode == "blacklist"
        assert comp.network.extra_cidrs_mode == "blacklist"

        # 1. Under original blacklist base -> DROP rules + DNS block
        cfg_bl, _ = Profile(profiles_dir / "bl-base.json").load(["true"])
        apply_compartment_to_config(cfg_bl, comp, base_dir=comp_root)
        script = generate_init_script(cfg_bl.network_filter, "/sbin/iptables", "/sbin/ip6tables", False)
        assert "-d 10.0.0.0/8 -j DROP" in script
        assert "-d fc00::/7 -j DROP" in script
        proxy = DnsProxy(
            upstream_dns="1.1.1.1",
            mode=cfg_bl.network.hostname_mode,
            hosts=cfg_bl.network.hostname_hosts,
        )
        assert proxy._should_block_locked("blocked.example") is True

        # 2. Switch ONLY policy to whitelist, save, reload -> MUST fail closed
        comp.policy = "wl-base"
        save_compartment(comp, base_dir=comp_root)
        reloaded = load_compartment("saved-replace", base_dir=comp_root)
        assert reloaded.network.extra_hosts_mode == "blacklist"
        assert reloaded.network.extra_cidrs_mode == "blacklist"
        cfg_wl, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        with pytest.raises(CompartmentValidationError, match="hostname_mode explicitly"):
            apply_compartment_to_config(cfg_wl, reloaded, base_dir=comp_root)
        reloaded_ip_only = load_compartment("saved-replace", base_dir=comp_root)
        reloaded_ip_only.network.extra_hosts = []
        with pytest.raises(CompartmentValidationError, match="ip_mode explicitly"):
            apply_compartment_to_config(cfg_wl, reloaded_ip_only, base_dir=comp_root)

        # Also verify legacy untagged replacement JSON fails closed on policy switch + save
        legacy_dir = comp_root / "legacy-rep"
        legacy_dir.mkdir(parents=True, mode=0o700)
        (legacy_dir / "home").mkdir(mode=0o700)
        (legacy_dir / "compartment.json").write_text(
            json.dumps({
                "name": "legacy-rep",
                "policy": "bl-base",
                "color": "blue",
                "disposable": False,
                "bound_dirs": [],
                "env_vars": {},
                "network": {
                    "share_net": None,
                    "network_mode": None,
                    "hostname_mode": None,
                    "replace_hosts": True,
                    "extra_hosts": ["blocked.example"],
                    "ip_mode": None,
                    "replace_cidrs": True,
                    "extra_cidrs": ["10.0.0.0/8", "fc00::/7"],
                    "allow_loopback": None,
                    "expose_ports": [],
                    "host_ports": [],
                },
                "dbus_talk": [],
                "dbus_own": [],
                "dbus_see": [],
                "description": "",
            }),
            encoding="utf-8",
        )
        legacy = load_compartment("legacy-rep", base_dir=comp_root)
        legacy.policy = "wl-base"
        save_compartment(legacy, base_dir=comp_root)
        legacy_after = load_compartment("legacy-rep", base_dir=comp_root)
        assert legacy_after.network.extra_hosts_mode == "blacklist"
        assert legacy_after.network.extra_cidrs_mode == "blacklist"
        with pytest.raises(CompartmentValidationError, match="hostname_mode explicitly"):
            apply_compartment_to_config(Profile(profiles_dir / "wl-base.json").load(["true"])[0], legacy_after, base_dir=comp_root)

        # 3. Pinning modes explicitly to blacklist preserves both denials under whitelist base
        pinned = load_compartment("saved-replace", base_dir=comp_root)
        pinned.network.hostname_mode = "blacklist"
        pinned.network.ip_mode = "blacklist"
        cfg_pin, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        apply_compartment_to_config(cfg_pin, pinned, base_dir=comp_root)
        assert cfg_pin.network.hostname_mode == "blacklist"
        assert cfg_pin.network.ip_mode == "blacklist"
        script_pin = generate_init_script(cfg_pin.network_filter, "/sbin/iptables", "/sbin/ip6tables", False)
        assert "-d 10.0.0.0/8 -j DROP" in script_pin
        assert "-d fc00::/7 -j DROP" in script_pin
        assert DnsProxy(upstream_dns="1.1.1.1", mode="blacklist", hosts=cfg_pin.network.hostname_hosts)._should_block_locked("blocked.example") is True

        # 4. Explicit whitelist replacement AND empty replacement continue to work
        explicit_wl = Compartment(
            name="explicit-wl-rep",
            policy="wl-base",
            network=NetworkOverrides(
                hostname_mode="whitelist",
                ip_mode="whitelist",
                replace_hosts=True,
                replace_cidrs=True,
                extra_hosts=["allowed.example"],
                extra_cidrs=["198.51.100.1/32"],
            ),
        )
        cfg_ok, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        apply_compartment_to_config(cfg_ok, explicit_wl, base_dir=comp_root)
        assert cfg_ok.network.hostname_hosts == ["allowed.example"]
        assert cfg_ok.network.ip_cidrs == ["198.51.100.1/32"]

        empty_rep = Compartment(
            name="empty-rep",
            policy="wl-base",
            network=NetworkOverrides(
                replace_hosts=True,
                replace_cidrs=True,
                extra_hosts=[],
                extra_cidrs=[],
            ),
        )
        cfg_empty, _ = Profile(profiles_dir / "wl-base.json").load(["true"])
        cfg_empty.network.hostname_hosts = ["old.example"]
        cfg_empty.network.ip_cidrs = ["10.0.0.0/8"]
        apply_compartment_to_config(cfg_empty, empty_rep, base_dir=comp_root)
        assert cfg_empty.network.hostname_hosts == []
        assert cfg_empty.network.ip_cidrs == []


class TestLoopbackInversionRegression:
    """Loopback allowance stays independent of broad blacklist/whitelist rules."""

    def test_allow_loopback_independent_of_broad_blacklist_and_whitelist(self, tmp_path):
        """Regression (#216): allow_loopback=True keeps 0.0.0.0/0 & ::/0 drops; allow_loopback=False drops lo in whitelist."""
        from bui.core.net.control_server import LiveNetController
        from bui.core.net.iptables import generate_init_script, is_pure_loopback_cidr

        assert is_pure_loopback_cidr("127.0.0.0/8") is True
        assert is_pure_loopback_cidr("::1/128") is True
        assert is_pure_loopback_cidr("0.0.0.0/0") is False
        assert is_pure_loopback_cidr("::/0") is False
        assert is_pure_loopback_cidr("126.0.0.0/7") is False

        # Case A: Broad dual-stack blacklist + allow_loopback=True
        cfg_bl = SandboxConfig(command=["true"])
        cfg_bl.network.share_net = True
        cfg_bl.network.network_mode = "filter"
        cfg_bl.network.ip_mode = "blacklist"
        cfg_bl.network.ip_cidrs = ["0.0.0.0/0", "::/0"]
        comp_allow = Compartment(
            name="allow-lo-broad",
            policy="custom",
            network=NetworkOverrides(allow_loopback=True),
        )
        apply_compartment_to_config(cfg_bl, comp_allow, base_dir=tmp_path)
        assert "0.0.0.0/0" in cfg_bl.network.ip_cidrs
        assert "::/0" in cfg_bl.network.ip_cidrs
        assert cfg_bl.network.allow_loopback is True

        script_bl = generate_init_script(cfg_bl.network_filter, "/sbin/iptables", "/sbin/ip6tables", False)
        assert script_bl.index("iptables -A OUTPUT -o lo -j ACCEPT") < script_bl.index("iptables -A OUTPUT -d 0.0.0.0/0 -j DROP")
        assert script_bl.index("ip6tables -A OUTPUT -o lo -j ACCEPT") < script_bl.index("ip6tables -A OUTPUT -d ::/0 -j DROP")

        ctrl_bl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            initial_state={
                "ip_mode": "blacklist",
                "ip_cidrs": ["0.0.0.0/0", "::/0"],
                "allow_loopback": True,
            },
            dry_run=True,
        )
        v4_live = ctrl_bl._build_family_rules(ipv6=False)
        v6_live = ctrl_bl._build_family_rules(ipv6=True)
        assert v4_live.index(["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"]) < v4_live.index(["-A", "OUTPUT", "-d", "0.0.0.0/0", "-j", "DROP"])
        assert v6_live.index(["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"]) < v6_live.index(["-A", "OUTPUT", "-d", "::/0", "-j", "DROP"])

        # Case B: IP whitelist + allow_loopback=False
        cfg_wl = SandboxConfig(command=["true"])
        cfg_wl.network.share_net = True
        cfg_wl.network.network_mode = "filter"
        cfg_wl.network.ip_mode = "whitelist"
        cfg_wl.network.ip_cidrs = ["198.51.100.1/32", "2001:db8::1/128"]
        comp_deny = Compartment(
            name="deny-lo-wl",
            policy="custom",
            network=NetworkOverrides(allow_loopback=False),
        )
        apply_compartment_to_config(cfg_wl, comp_deny, base_dir=tmp_path)
        script_wl = generate_init_script(cfg_wl.network_filter, "/sbin/iptables", "/sbin/ip6tables", False)
        assert "iptables -A OUTPUT -o lo -j ACCEPT" not in script_wl
        assert "ip6tables -A OUTPUT -o lo -j ACCEPT" not in script_wl
        assert "iptables -A OUTPUT -d 127.0.0.0/8 -j DROP" in script_wl
        assert "ip6tables -A OUTPUT -d ::1/128 -j DROP" in script_wl
        assert "iptables -A OUTPUT -d 198.51.100.1/32 -j ACCEPT" in script_wl
        assert "ip6tables -A OUTPUT -d 2001:db8::1/128 -j ACCEPT" in script_wl

        ctrl_wl = LiveNetController(
            iptables_path="/sbin/iptables",
            ip6tables_path="/sbin/ip6tables",
            initial_state={
                "ip_mode": "whitelist",
                "ip_cidrs": ["198.51.100.1/32", "2001:db8::1/128"],
                "allow_loopback": False,
            },
            dry_run=True,
        )
        v4_wl = ctrl_wl._build_family_rules(ipv6=False)
        v6_wl = ctrl_wl._build_family_rules(ipv6=True)
        assert ["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"] not in v4_wl
        assert ["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"] not in v6_wl
        assert ["-A", "OUTPUT", "-d", "127.0.0.0/8", "-j", "DROP"] in v4_wl
        assert ["-A", "OUTPUT", "-d", "::1/128", "-j", "DROP"] in v6_wl
        assert ["-A", "OUTPUT", "-d", "198.51.100.1/32", "-j", "ACCEPT"] in v4_wl
        assert ["-A", "OUTPUT", "-d", "2001:db8::1/128", "-j", "ACCEPT"] in v6_wl


class TestIpJsonParsingValidation365:
    """#365: _parse_ip_addr_json / _parse_ip_route_json warn on corrupt/unexpected ip -j output (or raise in strict mode)."""

    @pytest.mark.parametrize("bad_payload", ["{not json", '{"unexpected": "dict"}', "[123]"])
    def test_parse_ip_addr_and_route_json_warn_and_strict_raise(self, bad_payload):
        from bui.core.net.utils import _parse_ip_addr_json, _parse_ip_route_json

        addr_warnings: list[str] = []
        v4, v6 = _parse_ip_addr_json(bad_payload, warnings_out=addr_warnings)
        assert v4 == [] and v6 == []
        assert addr_warnings

        with pytest.raises(ValueError):
            _parse_ip_addr_json(bad_payload, strict=True)

        route_warnings: list[str] = []
        r4, r6 = _parse_ip_route_json(bad_payload, ipv6=False, warnings_out=route_warnings)
        assert r4 == [] and r6 == []
        assert route_warnings

        with pytest.raises(ValueError):
            _parse_ip_route_json(bad_payload, ipv6=True, strict=True)

    def test_discover_host_and_lan_cidrs_surfaces_json_warnings(self):
        from unittest.mock import MagicMock, patch
        from bui.core.net.utils import discover_host_and_lan_cidrs_with_status

        class _FakeProc:
            returncode = 0

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def communicate(self, timeout=None):
                return ("{corrupt", "")

        with (
            patch("bui.core.net.utils.shutil.which", return_value="/sbin/ip"),
            patch("bui.core.net.utils.subprocess.Popen", return_value=_FakeProc()),
        ):
            cidrs, warnings = discover_host_and_lan_cidrs_with_status()
        assert cidrs == []
        assert len(warnings) == 3
        assert all("Malformed JSON" in w for w in warnings)


class TestSecretsHandoffHostPortsMulticallAndAuditSigxfsz:
    """Verify secrets_handoff fail-closed checks, host_ports bool rejection, per-family multicall, and Audit SIGXFSZ (#385)."""

    def test_secrets_handoff_fail_closed_self_root_none_and_deep_ancestor_cap(self):
        import os
        import struct
        from unittest.mock import MagicMock, patch
        from bui.core.net.secrets_handoff import _has_bwrap_ancestor, _verify_peer

        with patch(
            "bui.core.net.secrets_handoff._read_proc_comm_and_ppid",
            side_effect=lambda p: ("bash", p + 1),
        ):
            assert _has_bwrap_ancestor(10, max_depth=64) is True

        fake_conn = MagicMock()
        fake_conn.getsockopt.return_value = struct.pack("3i", os.getpid(), os.getuid(), os.getgid())
        with patch("bui.core.net.secrets_handoff._read_root_mount_identity", return_value=None):
            assert _verify_peer(fake_conn) is False

    def test_host_ports_reject_bool_dns_safe_ip_per_family_multicall_and_audit_sigxfsz(self):
        import signal
        from types import SimpleNamespace
        from unittest.mock import patch
        from bui.core.model.network_filter import NetworkFilter, PortForwarding
        from bui.core.net.dns_forward import DNSForwarding
        from bui.core.net.iptables import generate_iptables_rules, resolve_family_multicall
        from bui.core.net.pasta_args import generate_pasta_args
        from bui.core.net.pasta_bootstrap import apply_firewall_plan, run_bootstrap

        nf_bool = NetworkFilter(port_forwarding=PortForwarding(host_ports=[True]))  # type: ignore[list-item]
        with pytest.raises(ValueError):
            generate_pasta_args(nf_bool)
        with pytest.raises(ValueError):
            generate_iptables_rules(nf_bool)

        bad_dns = DNSForwarding(servers=(("169.254.53.53;id", "127.0.0.53"),))
        with pytest.raises(ValueError):
            generate_iptables_rules(NetworkFilter(), dns_forwarding=bad_dns)

        assert resolve_family_multicall("/usr/sbin/xtables-nft-multi", "/usr/sbin/ip6tables", True) == (True, False)
        assert resolve_family_multicall("/usr/sbin/iptables", "/usr/sbin/xtables-nft-multi", False) == (False, True)

        seen_cmds: list[list[str]] = []

        def _fake_run(cmd, **_kw):
            seen_cmds.append(list(cmd))
            return SimpleNamespace(returncode=0, stderr=b"")

        apply_firewall_plan(
            {
                "iptables_path": "/usr/sbin/xtables-nft-multi",
                "ip6tables_path": "/usr/sbin/ip6tables",
                "is_multicall": True,
                "v4_is_multicall": True,
                "v6_is_multicall": False,
                "v4_rules": [["-A", "OUTPUT", "-j", "ACCEPT"]],
                "v6_rules": [["-A", "OUTPUT", "-j", "ACCEPT"]],
            },
            run_fn=_fake_run,
        )
        assert seen_cmds[0][:2] == ["/usr/sbin/xtables-nft-multi", "iptables-restore"]
        assert seen_cmds[1][0] != "/usr/sbin/ip6tables" or "ip6tables-restore" not in seen_cmds[1][1:]

        with patch("bui.core.net.pasta_bootstrap.signal.signal") as mock_sig:
            run_bootstrap(
                {
                    "schema_version": 1,
                    "mode": "audit",
                    "firewall": None,
                    "dns_proxy": None,
                    "control_server": None,
                    "seccomp_filter_path": None,
                    "secrets_file_path": None,
                    "cgroup_payload": False,
                    "restore_sigint": False,
                    "restore_umask": None,
                    "restore_fsize_soft": None,
                    "exec_argv": ["/bin/true"],
                },
                exec_fn=lambda *_a: None,
            )
        mock_sig.assert_any_call(signal.SIGXFSZ, signal.SIG_DFL)
