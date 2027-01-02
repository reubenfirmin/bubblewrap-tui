"""iptables rule generation for network filtering."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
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
DNS_DENY_CHAIN = "BUI_DNS_DENY"


def blacklist_covers_default_route(cidrs: Sequence[str]) -> bool:
    """Return True if ``cidrs`` collectively cover all IPv4 (``0.0.0.0/0``) and/or IPv6 (``::/0``) space (#357)."""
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


def should_suppress_upstream_dns(
    ip_mode: str,
    ip_cidrs: Sequence[str],
    dns_mode: str,
) -> bool:
    """Return True when unrestricted recursive DNS must be blocked to prevent DNS tunneling (#244, #357).

    Suppresses upstream DNS whenever:
    - ``ip_mode == "whitelist"`` and ``dns_mode != "whitelist"`` (including ``off`` and ``blacklist``), OR
    - ``ip_mode == "blacklist"`` and ``dns_mode != "whitelist"`` and ``ip_cidrs`` covers
      ``0.0.0.0/0`` and/or ``::/0``.
    """
    if dns_mode == "whitelist":
        return False
    if ip_mode == "whitelist":
        return True
    if ip_mode == "blacklist":
        return blacklist_covers_default_route(ip_cidrs)
    return False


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


def is_loopback_cidr(cidr: str) -> bool:
    """Return True if ``cidr`` overlaps IPv4 (127.0.0.0/8) or IPv6 (::1/128) loopback."""
    return _overlaps_loopback_v4(cidr) or _overlaps_loopback_v6(cidr)


def is_pure_loopback_cidr(cidr: str) -> bool:
    """Return True iff ``cidr`` is strictly contained inside IPv4 or IPv6 loopback (#216).

    Unlike :func:`is_loopback_cidr` (overlap), returns ``False`` for supernets
    such as ``0.0.0.0/0``, ``::/0``, or ``126.0.0.0/7`` so allowing loopback can
    never silently discard external destination blocks.
    """
    try:
        if ":" in cidr:
            net = ipaddress.ip_network(cidr if "/" in cidr else f"{cidr}/128", strict=False)
            return net.subnet_of(IPV6_LOOPBACK)
        net = ipaddress.ip_network(cidr if "/" in cidr else f"{cidr}/32", strict=False)
        return net.subnet_of(IPV4_LOOPBACK)
    except ValueError:
        return False


def _covers_loopback_v4(cidr: str) -> bool:
    """Return True iff ``cidr`` covers the entire IPv4 loopback range ``127.0.0.0/8`` (#316)."""
    try:
        net = ipaddress.ip_network(cidr if "/" in cidr else f"{cidr}/32", strict=False)
        return isinstance(net, ipaddress.IPv4Network) and IPV4_LOOPBACK.subnet_of(net)
    except ValueError:
        return False


def _covers_loopback_v6(cidr: str) -> bool:
    """Return True iff ``cidr`` covers IPv6 loopback ``::1/128`` (#316)."""
    try:
        net = ipaddress.ip_network(cidr if "/" in cidr else f"{cidr}/128", strict=False)
        return isinstance(net, ipaddress.IPv6Network) and IPV6_LOOPBACK.subnet_of(net)
    except ValueError:
        return False


def is_multicall_binary(path: str | None) -> bool:
    """Return True if ``path`` points to a multi-call xtables binary (e.g. xtables-nft-multi, #385)."""
    if not path:
        return False
    return "multi" in os.path.basename(path)


def resolve_family_multicall(
    iptables_path: str | None,
    ip6tables_path: str | None,
    is_multicall: bool = False,
) -> tuple[bool, bool]:
    """Resolve ``(v4_is_multicall, v6_is_multicall)`` independently per address family (#385)."""
    v4_hint = is_multicall_binary(iptables_path)
    v6_hint = is_multicall_binary(ip6tables_path)
    if v4_hint or v6_hint:
        return (v4_hint, v6_hint)
    return (bool(is_multicall and iptables_path), bool(is_multicall and ip6tables_path))


def validate_host_port(port: object) -> int:
    """Strictly validate a ``host_ports`` entry, rejecting booleans and non-integers (#385)."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid host_ports entry {port!r}: expected integer between 1 and 65535")
    return port


def find_iptables() -> tuple[str | None, str | None, bool]:
    """Find iptables/ip6tables and determine if they're multi-call binaries.

    Returns:
        Tuple of (iptables_real_path, ip6tables_real_path, is_multicall).
        Paths are resolved (following symlinks). ``is_multicall`` is True if
        either binary is a multi-call binary (use :func:`resolve_family_multicall`
        or :func:`is_multicall_binary` for per-family checks).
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

    # Report True if either resolved binary is multi-call; callers resolve per family (#385).
    is_multicall = is_multicall_binary(iptables) or is_multicall_binary(ip6tables)

    return (iptables, ip6tables, is_multicall)


def check_iptables() -> bool:
    """Check if iptables is available."""
    iptables, _, _ = find_iptables()
    return iptables is not None


@dataclass
class _FilterTargets:
    """Validated IPv4/IPv6 allow and block targets collected from a NetworkFilter."""

    v4_allow: list[str] = field(default_factory=list)
    v6_allow: list[str] = field(default_factory=list)
    v4_block: list[str] = field(default_factory=list)
    v6_block: list[str] = field(default_factory=list)

    @property
    def blocks_loopback_v4(self) -> bool:
        return any(_overlaps_loopback_v4(ip) for ip in self.v4_block)

    @property
    def blocks_loopback_v6(self) -> bool:
        return any(_overlaps_loopback_v6(ip) for ip in self.v6_block)


def _safe_ip(ip: str) -> str:
    """Fail-closed validation before interpolating an IP/CIDR into iptables rules (#196)."""
    from bui.core.net.utils import validate_ip_for_shell

    validated = validate_ip_for_shell(ip)
    if validated is None:
        raise ValueError(f"Invalid IP/CIDR for iptables rule: {ip!r}")
    return validated


def _collect_filter_targets(nf: NetworkFilter, *, dns_proxy_active: bool) -> _FilterTargets:
    """Resolve and partition allow/block IP targets for IPv4 and IPv6."""
    from bui.core.model.network_filter import FilterMode
    from bui.core.net.utils import is_ipv6, resolve_hostname

    targets = _FilterTargets()

    # When DNS proxy is active, it handles hostname filtering via DNS interception;
    # only resolve hostnames into static iptables rules when DNS proxy is inactive.
    hf = nf.hostname_filter
    if hf.mode != FilterMode.OFF and not dns_proxy_active:
        for host in hf.hosts:
            ipv4s, ipv6s = resolve_hostname(host)
            if hf.mode == FilterMode.WHITELIST:
                targets.v4_allow.extend(ipv4s)
                targets.v6_allow.extend(ipv6s)
            else:
                targets.v4_block.extend(ipv4s)
                targets.v6_block.extend(ipv6s)

    ipf = nf.ip_filter
    if ipf.mode != FilterMode.OFF:
        for cidr in ipf.cidrs:
            if is_ipv6(cidr):
                (targets.v6_allow if ipf.mode == FilterMode.WHITELIST else targets.v6_block).append(cidr)
            else:
                (targets.v4_allow if ipf.mode == FilterMode.WHITELIST else targets.v4_block).append(cidr)

    return targets


def _add_base_and_dns_rules(
    v4_rules: list[str],
    v6_rules: list[str],
    nf: NetworkFilter,
    dns_forwarding: "DNSForwarding | None",
    *,
    dns_proxy_active: bool,
) -> None:
    """Emit base loopback/conntrack/killswitch rules, DNS proxy/forwarding, and host ports."""
    from bui.core.model.network_filter import FilterMode
    from bui.core.net.utils import is_ipv6

    # 1. Hook live kill switch into INPUT & OUTPUT first, then allow loopback INPUT.
    v4_rules.append(f"iptables -A INPUT -j {KILLSWITCH_CHAIN}")
    v6_rules.append(f"ip6tables -A INPUT -j {KILLSWITCH_CHAIN}")
    v4_rules.append("iptables -A INPUT -i lo -j ACCEPT")
    v6_rules.append("ip6tables -A INPUT -i lo -j ACCEPT")
    v4_rules.append(f"iptables -A OUTPUT -j {KILLSWITCH_CHAIN}")
    v6_rules.append(f"ip6tables -A OUTPUT -j {KILLSWITCH_CHAIN}")

    # Allow IPv6 Neighbor Discovery (RFC 4861 NS/NA) on OUTPUT so blacklisting
    # fe80::/10, fc00::/7, or ff00::/8 (or default-DROP whitelist) does not
    # break Layer-2 gateway MAC resolution (analogous to IPv4 ARP; pasta
    # terminates NDP locally on its tap device). Placed after KILLSWITCH_CHAIN
    # so live network cut still drops everything.
    v6_rules.append("ip6tables -A OUTPUT -p icmpv6 --icmpv6-type neighbor-solicitation -j ACCEPT")
    v6_rules.append("ip6tables -A OUTPUT -p icmpv6 --icmpv6-type neighbor-advertisement -j ACCEPT")

    # Suppress unrestricted recursive DNS whenever IP whitelist or default-route
    # blacklist (0.0.0.0/0 and/or ::/0) is active without a hostname whitelist (#244, #357).
    allow_upstream_dns = not should_suppress_upstream_dns(
        nf.ip_filter.mode.value,
        nf.ip_filter.cidrs,
        nf.hostname_filter.mode.value,
    )

    # Pasta translates just these DNS destinations to host resolvers. Permit
    # UDP and TCP DNS before the blacklist, and reserve every other port on
    # the alias so it cannot accidentally expose a host or LAN service.
    # When dns_proxy_active is True, require SO_MARK 0x53 (which requires
    # CAP_NET_ADMIN in pasta's userns and cannot be forged by sandboxed apps
    # inside bwrap --unshare-user) so sandboxed code cannot bypass the proxy.
    if dns_forwarding:
        mark_clause = " -m mark --mark 0x53" if dns_proxy_active else ""
        for address, _ in dns_forwarding.servers:
            _safe_ip(address)
            try:
                safe_addr = str(ipaddress.ip_address(address))
            except ValueError as exc:
                raise ValueError(f"Invalid DNS forwarding host address: {address!r}") from exc
            rules, tool = (v6_rules, "ip6tables") if is_ipv6(safe_addr) else (v4_rules, "iptables")
            if allow_upstream_dns:
                for protocol in ("udp", "tcp"):
                    rules.append(f"{tool} -A OUTPUT -d {safe_addr} -p {protocol} --dport 53{mark_clause} -j ACCEPT")
            rules.append(f"{tool} -A OUTPUT -d {safe_addr} -j DROP")

    # 2. Allow trusted live port-forwarder connections dialed by control_server.py
    # (SO_MARK 0x54 requires CAP_NET_ADMIN in pasta's userns and cannot be forged
    # by sandboxed processes inside bwrap --unshare-user).
    v4_rules.append("iptables -A OUTPUT -m mark --mark 0x54 -j ACCEPT")
    v6_rules.append("ip6tables -A OUTPUT -m mark --mark 0x54 -j ACCEPT")

    # 2b. If DNS proxy is active, allow DNS traffic to loopback AND allow the proxy's
    # own SO_MARK 0x53 upstream DNS queries before any blacklist/whitelist DROP rules.
    if dns_proxy_active:
        v4_rules.append("iptables -A OUTPUT -o lo -p udp --dport 53 -j ACCEPT")
        v4_rules.append("iptables -A OUTPUT -o lo -p tcp --dport 53 -j ACCEPT")
        v6_rules.append("ip6tables -A OUTPUT -o lo -p udp --dport 53 -j ACCEPT")
        v6_rules.append("ip6tables -A OUTPUT -o lo -p tcp --dport 53 -j ACCEPT")
        for rules, tool in ((v4_rules, "iptables"), (v6_rules, "ip6tables")):
            for protocol in ("udp", "tcp"):
                rules.append(
                    f"{tool} -A OUTPUT -o lo -p {protocol} --sport 53 "
                    "-m conntrack --ctstate ESTABLISHED -j ACCEPT"
                )
        if allow_upstream_dns:
            for rules, tool in ((v4_rules, "iptables"), (v6_rules, "ip6tables")):
                for protocol in ("udp", "tcp"):
                    rules.append(
                        f"{tool} -A OUTPUT -p {protocol} --dport 53 -m mark --mark 0x53 -j ACCEPT"
                    )

    # 2b-ii. Block direct external DNS (:53 without SO_MARK 0x53) and DNS-over-TLS/QUIC (:853)
    # whenever a local DNS proxy, pasta DNS forwarding alias, or hostname filter is active.
    if dns_proxy_active or bool(dns_forwarding and dns_forwarding.servers) or nf.hostname_filter.mode != FilterMode.OFF:
        for rules, tool in ((v4_rules, "iptables"), (v6_rules, "ip6tables")):
            for protocol in ("udp", "tcp"):
                rules.append(f"{tool} -A OUTPUT -p {protocol} --dport 53 -m mark ! --mark 0x53 -j DROP")
            for protocol in ("tcp", "udp"):
                rules.append(f"{tool} -A OUTPUT -p {protocol} --dport 853 -j DROP")

    # 2c. Allow explicitly configured host->sandbox forwarded ports (-T) on loopback
    # even when 127.0.0.0/8 / ::1 are blacklisted, scoped strictly to 127.0.0.1/::1 (#385).
    for hport in nf.port_forwarding.host_ports:
        port_int = validate_host_port(hport)
        v4_rules.append(f"iptables -A OUTPUT -o lo -d 127.0.0.1/32 -p tcp --dport {port_int} -j ACCEPT")
        v6_rules.append(f"ip6tables -A OUTPUT -o lo -d ::1/128 -p tcp --dport {port_int} -j ACCEPT")


def _add_filter_policy_rules(
    v4_rules: list[str],
    v6_rules: list[str],
    nf: NetworkFilter,
    targets: _FilterTargets,
    *,
    dns_proxy_active: bool,
) -> None:
    """Emit blacklist DROP, remaining loopback OUTPUT, whitelist ACCEPT, and default DROP."""
    from bui.core.model.network_filter import FilterMode

    # 3a. Dynamic hostname-block chain (BUI_DNS_DENY) and non-loopback blacklist DROP
    # rules come BEFORE any external ACCEPTs so live `bui net block-host` and IP/CIDR
    # blocks immediately sever active flows (#193, #370).
    if dns_proxy_active:
        v4_rules.append(f"iptables -A OUTPUT -j {DNS_DENY_CHAIN}")
        v6_rules.append(f"ip6tables -A OUTPUT -j {DNS_DENY_CHAIN}")

    v4_loopback_blocks: list[str] = []
    for ip in targets.v4_block:
        validated = _safe_ip(ip)
        if _overlaps_loopback_v4(validated):
            v4_loopback_blocks.append(validated)
        else:
            v4_rules.append(f"iptables -A OUTPUT -d {validated} -j DROP")

    v6_loopback_blocks: list[str] = []
    for ip in targets.v6_block:
        validated = _safe_ip(ip)
        if _overlaps_loopback_v6(validated):
            v6_loopback_blocks.append(validated)
        else:
            v6_rules.append(f"ip6tables -A OUTPUT -d {validated} -j DROP")

    # 3b. Allow established replies to loopback ONLY (keeps exposed sandbox servers
    # replying to host over lo even when 127.0.0.0/8 is blacklisted, while ensuring
    # revoking any external IP or BUI_DNS_ALLOW entry severs active external flows).
    v4_rules.append("iptables -A OUTPUT -d 127.0.0.0/8 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
    v6_rules.append("ip6tables -A OUTPUT -d ::1/128 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")

    # 3b-ii. Explicit independent loopback override (#216):
    # - allow_loopback=True emits -o lo ACCEPT before broad blacklist CIDRs (e.g. 0.0.0.0/0, ::/0)
    #   so loopback stays usable while external destinations remain DROPped.
    # - allow_loopback=False explicitly DROPs loopback even in IP whitelist mode.
    allow_lo = getattr(nf, "allow_loopback", None)
    if allow_lo is True:
        v4_rules.append("iptables -A OUTPUT -o lo -j ACCEPT")
        v6_rules.append("ip6tables -A OUTPUT -o lo -j ACCEPT")

    # 3c. Loopback-overlapping blacklist DROP rules (after loopback established replies).
    # Only skip emitting 127.0.0.0/8 or ::1/128 DROP when an existing blacklist entry
    # covers the ENTIRE loopback range (not merely a narrower subnet like 127.0.0.1/32, #316).
    if allow_lo is False:
        if not any(_covers_loopback_v4(c) for c in v4_loopback_blocks):
            v4_rules.append("iptables -A OUTPUT -d 127.0.0.0/8 -j DROP")
        if not any(_covers_loopback_v6(c) for c in v6_loopback_blocks):
            v6_rules.append("ip6tables -A OUTPUT -d ::1/128 -j DROP")
    for validated in v4_loopback_blocks:
        v4_rules.append(f"iptables -A OUTPUT -d {validated} -j DROP")
    for validated in v6_loopback_blocks:
        v6_rules.append(f"ip6tables -A OUTPUT -d {validated} -j DROP")

    # 4. Allow remaining loopback OUTPUT (only if not blocking loopback entirely)
    if allow_lo is None:
        if not targets.blocks_loopback_v4:
            v4_rules.append("iptables -A OUTPUT -o lo -j ACCEPT")
        if not targets.blocks_loopback_v6:
            v6_rules.append("ip6tables -A OUTPUT -o lo -j ACCEPT")

    # 5. Whitelist ACCEPT rules (static CIDRs and dynamic DNS-proxy allowlist)
    for ip in targets.v4_allow:
        validated = _safe_ip(ip)
        if validated:
            v4_rules.append(f"iptables -A OUTPUT -d {validated} -j ACCEPT")
    for ip in targets.v6_allow:
        validated = _safe_ip(ip)
        if validated:
            v6_rules.append(f"ip6tables -A OUTPUT -d {validated} -j ACCEPT")

    hostname_whitelist_active = nf.hostname_filter.mode == FilterMode.WHITELIST
    if hostname_whitelist_active and dns_proxy_active:
        v4_rules.append(f"iptables -A OUTPUT -j {DNS_ALLOW_CHAIN}")
        v6_rules.append(f"ip6tables -A OUTPUT -j {DNS_ALLOW_CHAIN}")

    # 6. Default-DROP when IP whitelist OR hostname whitelist is active.
    if nf.ip_filter.mode == FilterMode.WHITELIST or hostname_whitelist_active:
        v4_rules.append("iptables -A OUTPUT -j DROP")
        v6_rules.append("ip6tables -A OUTPUT -j DROP")


def generate_iptables_rules(
    nf: NetworkFilter,
    dns_forwarding: "DNSForwarding | None" = None,
    *,
    force_dns_proxy: bool = False,
) -> tuple[list[str], list[str]]:
    """Generate iptables and ip6tables commands from filter config.

    Rule ordering:
        1. Loopback INPUT, live kill switch, conntrack ESTABLISHED/RELATED
        2. DNS forwarding/proxy rules, port-forwarder mark, host-forwarded ports
        3. Blacklist DROP rules (including loopback if configured)
        4. Remaining loopback OUTPUT (only if not blocking loopback)
        5. Whitelist ACCEPT rules & dynamic BUI_DNS_ALLOW jump
        6. Final default DROP (if IP or hostname whitelist mode is active)

    Returns:
        Tuple of (iptables_rules, ip6tables_rules) as command strings.
    """
    from bui.core.net.dns_proxy import needs_dns_proxy

    v4_rules: list[str] = []
    v6_rules: list[str] = []
    dns_proxy_active = force_dns_proxy or needs_dns_proxy(nf.hostname_filter) or bool(nf.dns_server)
    targets = _collect_filter_targets(nf, dns_proxy_active=dns_proxy_active)

    _add_base_and_dns_rules(v4_rules, v6_rules, nf, dns_forwarding, dns_proxy_active=dns_proxy_active)
    _add_filter_policy_rules(v4_rules, v6_rules, nf, targets, dns_proxy_active=dns_proxy_active)

    return (v4_rules, v6_rules)


def _format_tool_cmd(binary_path: str, subcommand: str | None) -> str:
    quoted = shlex.quote(binary_path)
    return f"{quoted} {subcommand}" if subcommand else quoted


def _render_rule_line(rule: str, tool_name: str, tool_cmd: str) -> str:
    prefix = f"{tool_name} "
    if rule.startswith(prefix):
        return f"{tool_cmd} {rule[len(prefix):]}"
    return rule


def generate_iptables_arg_lists(
    nf: NetworkFilter,
    dns_forwarding: "DNSForwarding | None" = None,
    *,
    force_dns_proxy: bool = False,
) -> tuple[list[list[str]], list[list[str]]]:
    """Generate structured iptables/ip6tables argument lists for ``pasta_bootstrap.py`` (#344).

    Reuses :func:`generate_iptables_rules` so rule ordering, killswitch/DNS chain
    jumps, loopback coverage, and whitelist/blacklist semantics stay identical while
    removing shell-script generation and shell quoting entirely.
    """
    v4_lines, v6_lines = generate_iptables_rules(
        nf,
        dns_forwarding,
        force_dns_proxy=force_dns_proxy,
    )

    def _to_args(lines: list[str], tool_name: str) -> list[list[str]]:
        prefix = f"{tool_name} "
        out: list[list[str]] = []
        for line in lines:
            body = line[len(prefix) :] if line.startswith(prefix) else line
            tokens = shlex.split(body)
            if any("\x00" in tok or "\n" in tok or "\r" in tok for tok in tokens):
                raise ValueError(f"Unsafe control character in iptables rule: {line!r}")
            out.append(tokens)
        return out

    return _to_args(v4_lines, "iptables"), _to_args(v6_lines, "ip6tables")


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
