"""iptables rule generation for network filtering."""

from __future__ import annotations

import ipaddress
import logging
import os
import shlex
import shutil
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from bui.core.model.network_filter import NetworkFilter
    from bui.core.net.dns_forward import DNSForwarding

logger = logging.getLogger(__name__)

KILLSWITCH_CHAIN = "BUI_KILLSWITCH"
DNS_ALLOW_CHAIN = "BUI_DNS_ALLOW"


# Loopback networks for overlap detection
IPV4_LOOPBACK = ipaddress.ip_network("127.0.0.0/8")
IPV6_LOOPBACK = ipaddress.ip_network("::1/128")


def _overlaps_loopback_v4(cidr: str) -> bool:
    """Check if a CIDR overlaps with IPv4 loopback (127.0.0.0/8).

    Args:
        cidr: IP address or CIDR notation (e.g., "127.0.0.1", "127.0.0.0/24")

    Returns:
        True if the CIDR overlaps with loopback
    """
    try:
        # Handle bare IP addresses by treating them as /32
        if "/" not in cidr:
            network = ipaddress.ip_network(f"{cidr}/32", strict=False)
        else:
            network = ipaddress.ip_network(cidr, strict=False)
        return network.overlaps(IPV4_LOOPBACK)
    except ValueError:
        return False


def _overlaps_loopback_v6(cidr: str) -> bool:
    """Check if a CIDR overlaps with IPv6 loopback (::1/128).

    Args:
        cidr: IP address or CIDR notation (e.g., "::1", "::1/128")

    Returns:
        True if the CIDR overlaps with loopback
    """
    try:
        # Handle bare IP addresses by treating them as /128
        if "/" not in cidr:
            network = ipaddress.ip_network(f"{cidr}/128", strict=False)
        else:
            network = ipaddress.ip_network(cidr, strict=False)
        return network.overlaps(IPV6_LOOPBACK)
    except ValueError:
        return False


def find_iptables() -> tuple[str | None, str | None, bool]:
    """Find iptables/ip6tables and determine if they're multi-call binaries.

    Returns:
        Tuple of (iptables_real_path, ip6tables_real_path, is_multicall).
        Paths are resolved (following symlinks). is_multicall is True if
        the binary is xtables-nft-multi or similar multi-call binary.
    """

    def resolve(name: str) -> str | None:
        path = shutil.which(name)
        if path is None:
            return None
        try:
            return os.path.realpath(path)
        except OSError:
            return path

    iptables = resolve("iptables")
    ip6tables = resolve("ip6tables")

    # Check if it's a multi-call binary (like xtables-nft-multi)
    is_multicall = iptables is not None and "multi" in iptables

    return (iptables, ip6tables, is_multicall)


def check_iptables() -> bool:
    """Check if iptables is available."""
    iptables, _, _ = find_iptables()
    return iptables is not None


def generate_iptables_rules(
    nf: NetworkFilter,
    dns_forwarding: "DNSForwarding | None" = None,
    *,
    force_dns_proxy: bool = False,
) -> tuple[list[str], list[str]]:
    """Generate iptables and ip6tables commands from filter config.

    Args:
        nf: NetworkFilter configuration

    Returns:
        Tuple of (iptables_rules, ip6tables_rules) as command strings.
    """
    from bui.core.model.network_filter import FilterMode
    from bui.core.net.dns_proxy import needs_dns_proxy
    from bui.core.net.utils import is_ipv6, resolve_hostname, validate_ip_for_shell

    v4_rules: list[str] = []
    v6_rules: list[str] = []

    # Check if DNS proxy handles hostname filtering (or live DNS control/logging)
    dns_proxy_active = force_dns_proxy or needs_dns_proxy(nf.hostname_filter)

    # Collect all IPs to allow/block
    v4_allow: list[str] = []
    v6_allow: list[str] = []
    v4_block: list[str] = []
    v6_block: list[str] = []

    # Process hostname filter
    # When DNS proxy is active, it handles all hostname filtering via DNS interception
    # We don't add iptables rules for hostnames - the proxy is the gatekeeper
    # This allows the proxy to forward DNS queries and resolved IPs to be accessed
    hf = nf.hostname_filter
    if hf.mode != FilterMode.OFF and not dns_proxy_active:
        # Only use iptables for hostname filtering if DNS proxy is NOT active
        for host in hf.hosts:
            ipv4s, ipv6s = resolve_hostname(host)
            if hf.mode == FilterMode.WHITELIST:
                v4_allow.extend(ipv4s)
                v6_allow.extend(ipv6s)
            else:  # BLACKLIST
                v4_block.extend(ipv4s)
                v6_block.extend(ipv6s)

    # Process IP filter
    ipf = nf.ip_filter
    if ipf.mode != FilterMode.OFF:
        for cidr in ipf.cidrs:
            if is_ipv6(cidr):
                if ipf.mode == FilterMode.WHITELIST:
                    v6_allow.append(cidr)
                else:
                    v6_block.append(cidr)
            else:
                if ipf.mode == FilterMode.WHITELIST:
                    v4_allow.append(cidr)
                else:
                    v4_block.append(cidr)

    # Defense-in-depth: validate all IPs before interpolating into shell commands
    # While socket.getaddrinfo() should return safe values, re-validate to prevent
    # any potential shell injection if the resolution path is compromised
    def safe_ip(ip: str) -> str | None:
        validated = validate_ip_for_shell(ip)
        if validated is None:
            logger.warning(f"Skipping invalid IP for iptables rule: {ip!r}")
        return validated

    # Check if loopback addresses are being blocked
    # We need to know this to structure rules correctly
    # Use proper CIDR overlap detection to catch ranges like 127.0.0.0/24
    blocks_loopback_v4 = any(_overlaps_loopback_v4(ip) for ip in v4_block)
    blocks_loopback_v6 = any(_overlaps_loopback_v6(ip) for ip in v6_block)

    # Rule ordering is critical for correct behavior:
    # 1. Allow loopback INPUT (always needed for responses)
    # 2. If DNS proxy active, allow DNS to loopback (port 53) before any blocks
    # 3. Blacklist DROP rules (including loopback if configured)
    # 4. Allow remaining loopback OUTPUT (only if not blocking loopback)
    # 5. Whitelist ACCEPT rules
    # 6. Final DROP all (if whitelist mode)

    # 1. Always allow loopback INPUT, check live kill switch, and allow replies
    # to established connections. Allowing ESTABLISHED,RELATED on OUTPUT ensures
    # replies from exposed sandbox servers survive loopback/RFC1918 blacklists
    # while NEW sandbox-initiated connections stay blocked.
    v4_rules.append("iptables -A INPUT -i lo -j ACCEPT")
    v6_rules.append("ip6tables -A INPUT -i lo -j ACCEPT")
    v4_rules.append(f"iptables -A OUTPUT -j {KILLSWITCH_CHAIN}")
    v6_rules.append(f"ip6tables -A OUTPUT -j {KILLSWITCH_CHAIN}")
    v4_rules.append("iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
    v6_rules.append("ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")

    # Pasta translates just these DNS destinations to host resolvers. Permit
    # UDP and TCP DNS before the blacklist, and reserve every other port on
    # the alias so it cannot accidentally expose a host or LAN service.
    # When dns_proxy_active is True, require SO_MARK 0x53 (which requires
    # CAP_NET_ADMIN in pasta's userns and cannot be forged by sandboxed apps
    # inside bwrap --unshare-user) so sandboxed code cannot bypass the proxy.
    if dns_forwarding:
        mark_clause = " -m mark --mark 0x53" if dns_proxy_active else ""
        for address, _ in dns_forwarding.servers:
            rules, tool = (v6_rules, "ip6tables") if is_ipv6(address) else (v4_rules, "iptables")
            for protocol in ("udp", "tcp"):
                rules.append(f"{tool} -A OUTPUT -d {address} -p {protocol} --dport 53{mark_clause} -j ACCEPT")
            rules.append(f"{tool} -A OUTPUT -d {address} -j DROP")

    # 2. Allow trusted live port-forwarder connections dialed by control_server.py
    # (SO_MARK 0x54 requires CAP_NET_ADMIN in pasta's userns and cannot be forged
    # by sandboxed processes inside bwrap --unshare-user).
    v4_rules.append("iptables -A OUTPUT -m mark --mark 0x54 -j ACCEPT")
    v6_rules.append("ip6tables -A OUTPUT -m mark --mark 0x54 -j ACCEPT")

    # 2b. If DNS proxy is active, allow DNS traffic to loopback AND allow the proxy's
    # own SO_MARK 0x53 upstream DNS queries before any blacklist/whitelist DROP rules
    # (so non-alias upstreams like direct host resolvers also work under hostname whitelist).
    if dns_proxy_active:
        v4_rules.append("iptables -A OUTPUT -o lo -p udp --dport 53 -j ACCEPT")
        v4_rules.append("iptables -A OUTPUT -o lo -p tcp --dport 53 -j ACCEPT")
        v6_rules.append("ip6tables -A OUTPUT -o lo -p udp --dport 53 -j ACCEPT")
        v6_rules.append("ip6tables -A OUTPUT -o lo -p tcp --dport 53 -j ACCEPT")
        # Replies from the local proxy must also survive a loopback blacklist.
        for rules, tool in ((v4_rules, "iptables"), (v6_rules, "ip6tables")):
            for protocol in ("udp", "tcp"):
                rules.append(
                    f"{tool} -A OUTPUT -o lo -p {protocol} --sport 53 "
                    "-m conntrack --ctstate ESTABLISHED -j ACCEPT"
                )
        for rules, tool in ((v4_rules, "iptables"), (v6_rules, "ip6tables")):
            for protocol in ("udp", "tcp"):
                rules.append(
                    f"{tool} -A OUTPUT -p {protocol} --dport 53 -m mark --mark 0x53 -j ACCEPT"
                )

    # 2b-ii. Block direct external DNS (:53 without SO_MARK 0x53) and DNS-over-TLS/QUIC (:853)
    # whenever a local DNS proxy, pasta DNS forwarding alias, or hostname filter is active.
    if dns_proxy_active or bool(dns_forwarding and dns_forwarding.servers) or hf.mode != FilterMode.OFF:
        for rules, tool in ((v4_rules, "iptables"), (v6_rules, "ip6tables")):
            for protocol in ("udp", "tcp"):
                rules.append(f"{tool} -A OUTPUT -p {protocol} --dport 53 -m mark ! --mark 0x53 -j DROP")
            for protocol in ("tcp", "udp"):
                rules.append(f"{tool} -A OUTPUT -p {protocol} --dport 853 -j DROP")

    # 2c. Allow explicitly configured host->sandbox forwarded ports (-T) on loopback
    # even when 127.0.0.0/8 / ::1 are blacklisted.
    for hport in nf.port_forwarding.host_ports:
        if isinstance(hport, int) and 1 <= hport <= 65535:
            v4_rules.append(f"iptables -A OUTPUT -o lo -p tcp --dport {hport} -j ACCEPT")
            v6_rules.append(f"ip6tables -A OUTPUT -o lo -p tcp --dport {hport} -j ACCEPT")

    # 3. Blacklist DROP rules - MUST come before general loopback accept AND before
    # BUI_DNS_ALLOW so DNS rebinding to private/loopback/metadata IPs is blocked.
    for ip in v4_block:
        validated = safe_ip(ip)
        if validated:
            v4_rules.append(f"iptables -A OUTPUT -d {validated} -j DROP")
    for ip in v6_block:
        validated = safe_ip(ip)
        if validated:
            v6_rules.append(f"ip6tables -A OUTPUT -d {validated} -j DROP")

    # 4. Allow remaining loopback OUTPUT (only if not blocking loopback entirely)
    if not blocks_loopback_v4:
        v4_rules.append("iptables -A OUTPUT -o lo -j ACCEPT")
    if not blocks_loopback_v6:
        v6_rules.append("ip6tables -A OUTPUT -o lo -j ACCEPT")

    # 5. Whitelist ACCEPT rules (static CIDRs and dynamic DNS-proxy allowlist)
    for ip in v4_allow:
        validated = safe_ip(ip)
        if validated:
            v4_rules.append(f"iptables -A OUTPUT -d {validated} -j ACCEPT")
    for ip in v6_allow:
        validated = safe_ip(ip)
        if validated:
            v6_rules.append(f"ip6tables -A OUTPUT -d {validated} -j ACCEPT")

    hostname_whitelist_active = hf.mode == FilterMode.WHITELIST
    if hostname_whitelist_active and dns_proxy_active:
        v4_rules.append(f"iptables -A OUTPUT -j {DNS_ALLOW_CHAIN}")
        v6_rules.append(f"ip6tables -A OUTPUT -j {DNS_ALLOW_CHAIN}")

    # 6. Default-DROP when IP whitelist OR hostname whitelist is active.
    # In hostname whitelist mode (Option 1A), dns_proxy.py dynamically populates
    # BUI_DNS_ALLOW from approved A/AAAA DNS responses, blocking direct-IP and
    # DoH bypasses (and failing closed on empty whitelists).
    ip_whitelist_active = ipf.mode == FilterMode.WHITELIST
    if ip_whitelist_active or hostname_whitelist_active:
        v4_rules.append("iptables -A OUTPUT -j DROP")
        v6_rules.append("ip6tables -A OUTPUT -j DROP")

    return (v4_rules, v6_rules)


def _format_tool_cmd(binary_path: str, subcommand: str | None) -> str:
    quoted = shlex.quote(binary_path)
    return f"{quoted} {subcommand}" if subcommand else quoted


def _render_rule_line(rule: str, tool_name: str, tool_cmd: str) -> str:
    prefix = f"{tool_name} "
    if rule.startswith(prefix):
        return f"{tool_cmd} {rule[len(prefix):]}"
    return rule


def generate_init_script(
    nf: NetworkFilter,
    iptables_path: str,
    ip6tables_path: str | None,
    is_multicall: bool,
    dns_forwarding: "DNSForwarding | None" = None,
    *,
    force_dns_proxy: bool = False,
) -> str:
    """Generate an init script that sets up iptables rules.

    This script is run inside the sandbox before the user command
    to set up network filtering rules.

    Args:
        nf: NetworkFilter configuration
        iptables_path: Resolved path to iptables binary
        ip6tables_path: Resolved path to ip6tables binary (may be None)
        is_multicall: True if the binary is a multi-call binary (like xtables-nft-multi)

    Returns:
        Shell script content as a string.
    """
    v4_rules, v6_rules = generate_iptables_rules(
        nf,
        dns_forwarding,
        force_dns_proxy=force_dns_proxy,
    )

    lines: list[str] = []

    # For multi-call binaries (xtables-nft-multi), invoke as: '/path/to/binary' iptables <args>
    # Always shell-quote binary paths so spaces/metacharacters cannot inject shell syntax.
    if is_multicall:
        v4_cmd = _format_tool_cmd(iptables_path, "iptables")
        v6_cmd = _format_tool_cmd(ip6tables_path, "ip6tables") if ip6tables_path else None
    else:
        v4_cmd = _format_tool_cmd(iptables_path, None)
        v6_cmd = _format_tool_cmd(ip6tables_path, None) if ip6tables_path else None

    def _emit_family(label: str, tool_name: str, tool_cmd: str, rules: list[str]) -> None:
        lines.append(f"# {label} rules")
        lines.append(f"{tool_cmd} -N {KILLSWITCH_CHAIN} 2>/dev/null || true")
        lines.append(f"{tool_cmd} -F {KILLSWITCH_CHAIN}")
        if force_dns_proxy or any(DNS_ALLOW_CHAIN in r for r in rules):
            lines.append(f"{tool_cmd} -N {DNS_ALLOW_CHAIN} 2>/dev/null || true")
            lines.append(f"{tool_cmd} -F {DNS_ALLOW_CHAIN}")
        for rule in rules:
            lines.append(_render_rule_line(rule, tool_name, tool_cmd))
        lines.append("")

    _emit_family("IPv4", "iptables", v4_cmd, v4_rules)

    if v6_cmd and v6_rules:
        _emit_family("IPv6", "ip6tables", v6_cmd, v6_rules)

    return "\n".join(lines)
