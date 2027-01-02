"""Network filtering utilities."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import logging
import shutil
import socket
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from bui.core.model.network_filter import NetworkFilter

logger = logging.getLogger(__name__)

# Kernel-enforced SO_MARK (requires CAP_NET_ADMIN in pasta's userns) used by
# control_server.py when dialing sandbox listeners for live host port forwards.
PORT_FORWARD_MARK = 0x54


@dataclass(frozen=True)
class ExposePortSpec:
    """Normalized specification for exposing a sandbox port to the host."""

    sandbox_port: int
    host_port: int
    bind_addr: str = "127.0.0.1"

    def __post_init__(self) -> None:
        if not validate_port(self.sandbox_port):
            raise ValueError(f"Invalid sandbox port: {self.sandbox_port!r}")
        if not validate_port(self.host_port):
            raise ValueError(f"Invalid host port: {self.host_port!r}")
        ipaddress.ip_address(self.bind_addr)

    @property
    def is_ipv6(self) -> bool:
        return ":" in self.bind_addr

    def to_config_value(self) -> int | str:
        """Serialize compactly while staying backward-compatible with ``list[int]``."""
        if self.bind_addr == "127.0.0.1" and self.host_port == self.sandbox_port:
            return self.sandbox_port
        if self.bind_addr == "127.0.0.1":
            return f"{self.host_port}:{self.sandbox_port}"
        if self.is_ipv6:
            return f"[{self.bind_addr}]:{self.host_port}:{self.sandbox_port}"
        return f"{self.bind_addr}:{self.host_port}:{self.sandbox_port}"

    def to_pasta_spec(self, *, auto: bool = False) -> str:
        """Format as a ``pasta -t`` argument (``ADDR/HOST_PORT[:NS_PORT][,auto]``)."""
        base = (
            f"{self.bind_addr}/{self.host_port}"
            if self.host_port == self.sandbox_port
            else f"{self.bind_addr}/{self.host_port}:{self.sandbox_port}"
        )
        return f"{base},auto" if auto else base

    def host_label(self) -> str:
        """Human-readable ``host:port`` display string."""
        if self.is_ipv6:
            return f"[{self.bind_addr}]:{self.host_port}"
        return f"{self.bind_addr}:{self.host_port}"


def parse_expose_port_spec(raw: int | str | ExposePortSpec) -> ExposePortSpec:
    """Parse an exposed-port spec into an :class:`ExposePortSpec`.

    Supported formats:
    - ``8080`` or ``"8080"`` -> ``127.0.0.1:8080 -> sandbox:8080``
    - ``"18080:8080"`` -> ``127.0.0.1:18080 -> sandbox:8080``
    - ``"0.0.0.0:8080"`` -> ``0.0.0.0:8080 -> sandbox:8080``
    - ``"0.0.0.0:18080:8080"`` -> ``0.0.0.0:18080 -> sandbox:8080``
    - ``"[::1]:8080"`` or ``"[::1]:18080:8080"`` -> IPv6 host bind
    """
    if isinstance(raw, ExposePortSpec):
        return raw
    if isinstance(raw, bool):
        raise ValueError(f"Invalid port spec: {raw!r}")
    if isinstance(raw, int):
        return ExposePortSpec(sandbox_port=raw, host_port=raw, bind_addr="127.0.0.1")
    if not isinstance(raw, str):
        raise ValueError(f"Invalid port spec: {raw!r}")

    text = raw.strip()
    if not text:
        raise ValueError("Empty port spec")

    bind_addr = "127.0.0.1"
    rest = text

    if text.startswith("["):
        end_bracket = text.find("]")
        if end_bracket == -1 or end_bracket + 1 >= len(text) or text[end_bracket + 1] != ":":
            raise ValueError(f"Invalid IPv6 port spec: {raw!r}")
        bind_addr = str(ipaddress.ip_address(text[1:end_bracket]))
        rest = text[end_bracket + 2 :]
        parts = rest.split(":")
    else:
        parts = text.split(":")
        if len(parts) >= 2:
            try:
                bind_addr = str(ipaddress.ip_address(parts[0]))
                parts = parts[1:]
            except ValueError:
                pass

    if len(parts) == 1:
        if not validate_port(parts[0]):
            raise ValueError(f"Invalid port in spec: {raw!r}")
        p = int(parts[0])
        return ExposePortSpec(sandbox_port=p, host_port=p, bind_addr=bind_addr)
    if len(parts) == 2:
        if not validate_port(parts[0]) or not validate_port(parts[1]):
            raise ValueError(f"Invalid port mapping in spec: {raw!r}")
        return ExposePortSpec(
            sandbox_port=int(parts[1]),
            host_port=int(parts[0]),
            bind_addr=bind_addr,
        )

    raise ValueError(f"Invalid port spec: {raw!r}")


from bui.core.model.errors import BuiError


class HostnameResolutionError(BuiError):
    """Raised when hostname resolution fails."""

    pass


from bui.core.primitives.distro import detect_distro  # noqa: F401 — re-exported for callers


def resolve_hostname(host: str) -> tuple[list[str], list[str]]:
    """Resolve hostname to IPv4 and IPv6 addresses.

    Args:
        host: Hostname to resolve (e.g., 'github.com')

    Returns:
        Tuple of (ipv4_list, ipv6_list) with deduplicated addresses.
    """
    ipv4: list[str] = []
    ipv6: list[str] = []

    try:
        # Get all address info (both IPv4 and IPv6)
        results = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for family, _, _, _, sockaddr in results:
            ip = sockaddr[0]
            if family == socket.AF_INET:
                ipv4.append(ip)
            elif family == socket.AF_INET6:
                ipv6.append(ip)
    except socket.gaierror as e:
        raise HostnameResolutionError(f"Failed to resolve hostname '{host}': {e}")

    return (list(set(ipv4)), list(set(ipv6)))  # Dedupe


def get_www_variant(host: str) -> str | None:
    """Get the www variant of a hostname.

    Args:
        host: Hostname (e.g., 'github.com' or 'www.github.com')

    Returns:
        The www variant if host doesn't start with www.,
        the non-www variant if it does, or None if neither applies.
    """
    if host.startswith("www."):
        return host[4:]  # Strip www.
    elif "." in host and not host.startswith("www."):
        return f"www.{host}"  # Add www.
    return None


def is_ipv6(cidr: str) -> bool:
    """Check if CIDR is IPv6.

    Args:
        cidr: IP address or CIDR range string

    Returns:
        True if IPv6, False otherwise.
    """
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        return network.version == 6
    except ValueError:
        return False


def validate_cidr(cidr: str) -> bool:
    """Validate if string is a valid CIDR or IP address.

    Args:
        cidr: IP address or CIDR range string

    Returns:
        True if valid, False otherwise.
    """
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False


def validate_port(port: int | str) -> bool:
    """Validate if port number is valid.

    Args:
        port: Port number (int or string)

    Returns:
        True if valid port (1-65535), False otherwise.
    """
    try:
        port_int = int(port)
        return 1 <= port_int <= 65535
    except (ValueError, TypeError):
        return False


def validate_ip_for_shell(ip: str) -> str | None:
    """Validate and sanitize an IP address/CIDR for shell use.

    Defense-in-depth: re-validate IPs before interpolating into shell commands.
    While socket.getaddrinfo() should return safe values, this provides an
    additional layer of protection against shell injection.

    Args:
        ip: IP address or CIDR string

    Returns:
        The validated IP/CIDR string, or None if invalid.
    """
    try:
        # Parse as network to handle both plain IPs and CIDR notation
        network = ipaddress.ip_network(ip, strict=False)
        # Return the normalized string representation
        return str(network)
    except ValueError:
        return None


_PRIVATE_LAN_MARKER_CIDRS = frozenset({
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
})


def _parse_ip_addr_json(
    raw_json: str,
    *,
    strict: bool = False,
    warnings_out: list[str] | None = None,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    """Extract non-loopback/non-link-local host interface IPs (incl. ``lo`` aliases & P2P peers, #316, #365).

    Emits an explicit warning (or raises ``ValueError`` when ``strict=True``) on
    malformed or unexpected ``ip -j addr`` JSON instead of silently returning empty lists.
    """
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []

    def _warn(msg: str) -> None:
        logger.warning(msg)
        if warnings_out is not None:
            warnings_out.append(msg)
        if strict:
            raise ValueError(msg)

    try:
        data = json.loads(raw_json)
    except (ValueError, TypeError) as exc:
        _warn(f"Malformed JSON from 'ip -j addr': {exc}")
        return v4, v6
    if not isinstance(data, list):
        _warn(f"Unexpected JSON schema from 'ip -j addr': expected list, got {type(data).__name__}")
        return v4, v6

    bad_entries = 0
    for iface in data:
        if not isinstance(iface, dict):
            bad_entries += 1
            continue
        addr_info = iface.get("addr_info")
        if addr_info is not None and not isinstance(addr_info, list):
            bad_entries += 1
            continue
        for addr in addr_info or ():
            if not isinstance(addr, dict):
                bad_entries += 1
                continue
            # Inspect both local interface IP and P2P remote peer IP ('address') (#316)
            for field_name in ("local", "address"):
                raw_ip = addr.get(field_name)
                if not isinstance(raw_ip, str):
                    continue
                try:
                    ip_obj = ipaddress.ip_address(raw_ip)
                except ValueError:
                    bad_entries += 1
                    continue
                if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
                    continue
                if isinstance(ip_obj, ipaddress.IPv4Address):
                    v4.append(ipaddress.IPv4Network((ip_obj, 32)))
                else:
                    v6.append(ipaddress.IPv6Network((ip_obj, 128)))
    if bad_entries:
        _warn(f"Ignored {bad_entries} malformed entry/entries in 'ip -j addr' output")
    return v4, v6


def _parse_ip_route_json(
    raw_json: str,
    *,
    ipv6: bool,
    strict: bool = False,
    warnings_out: list[str] | None = None,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    """Extract directly-connected on-link, VPN table, and non-loopback ``local`` prefixes (#316, #365).

    Emits an explicit warning (or raises ``ValueError`` when ``strict=True``) on
    malformed or unexpected ``ip -j route`` JSON instead of silently returning empty lists.
    """
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    family_label = "IPv6" if ipv6 else "IPv4"

    def _warn(msg: str) -> None:
        logger.warning(msg)
        if warnings_out is not None:
            warnings_out.append(msg)
        if strict:
            raise ValueError(msg)

    try:
        data = json.loads(raw_json)
    except (ValueError, TypeError) as exc:
        _warn(f"Malformed JSON from 'ip -j route' ({family_label}): {exc}")
        return v4, v6
    if not isinstance(data, list):
        _warn(
            f"Unexpected JSON schema from 'ip -j route' ({family_label}): "
            f"expected list, got {type(data).__name__}"
        )
        return v4, v6

    bad_entries = 0
    for route in data:
        if not isinstance(route, dict):
            bad_entries += 1
            continue
        rtype = str(route.get("type", "")).lower()
        if rtype and rtype not in ("unicast", "local"):
            continue
        dev = route.get("dev")
        if not dev or route.get("gateway") or route.get("nexthops"):
            continue
        if dev == "lo" and rtype != "local":
            continue
        dst = route.get("dst")
        if not isinstance(dst, str) or dst == "default":
            continue
        scope = str(route.get("scope", "")).lower()
        proto = str(route.get("protocol", "")).lower()
        allowed_scopes = ("link", "global", "universe", "site", "host") if rtype == "local" else ("link", "global", "universe", "site")
        if scope and scope not in allowed_scopes:
            continue
        if rtype != "local" and scope != "link" and proto not in ("", "kernel", "ra", "static", "boot", "dhcp", "none"):
            continue
        try:
            net = ipaddress.ip_network(dst, strict=False)
        except ValueError:
            bad_entries += 1
            continue
        if (net.version == 6) != ipv6:
            continue
        if net.prefixlen == 0:
            continue
        if net.version == 4 and net.prefixlen < 8:
            continue
        if net.version == 6 and net.prefixlen < 16:
            continue
        if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified:
            continue
        if isinstance(net, ipaddress.IPv4Network):
            v4.append(net)
        else:
            v6.append(net)
    if bad_entries:
        _warn(f"Ignored {bad_entries} malformed entry/entries in 'ip -j route' ({family_label}) output")
    return v4, v6


def discover_host_and_lan_cidrs_with_status() -> tuple[list[str], list[str]]:
    """Discover active host IPs and on-link/tunnel IPv4/IPv6 prefixes, returning ``(cidrs, warnings)`` (#195)."""
    ip_bin = shutil.which("ip")
    if not ip_bin:
        return [], ["'ip' command not found; dynamic host/LAN prefix blocking is degraded"]

    v4_nets: list[ipaddress.IPv4Network] = []
    v6_nets: list[ipaddress.IPv6Network] = []
    warnings: list[str] = []

    def _run_ip(args: list[str], label: str) -> str:
        try:
            with subprocess.Popen(
                [ip_bin, *args],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            ) as proc:
                try:
                    stdout, _ = proc.communicate(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
                    warnings.append(f"Timed out querying host {label} via 'ip'")
                    return ""
                if proc.returncode != 0:
                    warnings.append(f"Failed querying host {label} via 'ip' (exit {proc.returncode})")
                    return ""
                return stdout if isinstance(stdout, str) else ""
        except (OSError, subprocess.SubprocessError) as e:
            warnings.append(f"Error querying host {label} via 'ip': {e}")
            return ""

    addr_out = _run_ip(["-j", "addr", "show"], "addresses")
    if addr_out:
        a4, a6 = _parse_ip_addr_json(addr_out, warnings_out=warnings)
        v4_nets.extend(a4)
        v6_nets.extend(a6)

    r4_out = _run_ip(["-4", "-d", "-j", "route", "show", "table", "all"], "IPv4 routes")
    if r4_out:
        rt4, _ = _parse_ip_route_json(r4_out, ipv6=False, warnings_out=warnings)
        v4_nets.extend(rt4)

    r6_out = _run_ip(["-6", "-d", "-j", "route", "show", "table", "all"], "IPv6 routes")
    if r6_out:
        _, rt6 = _parse_ip_route_json(r6_out, ipv6=True, warnings_out=warnings)
        v6_nets.extend(rt6)

    collapsed_v4 = [str(n) for n in ipaddress.collapse_addresses(v4_nets)] if v4_nets else []
    collapsed_v6 = [str(n) for n in ipaddress.collapse_addresses(v6_nets)] if v6_nets else []
    return collapsed_v4 + collapsed_v6, warnings


def should_auto_block_host_lan(nf: "NetworkFilter") -> bool:
    """Return True when ``nf`` is a private-network blacklist that should auto-include host/LAN CIDRs."""
    from bui.core.model.network_filter import FilterMode

    if not nf.is_filter_mode() or nf.ip_filter.mode != FilterMode.BLACKLIST:
        return False
    return any(str(c).strip().lower() in _PRIVATE_LAN_MARKER_CIDRS for c in nf.ip_filter.cidrs)


def merge_dynamic_host_lan_cidrs(
    existing_cidrs: list[str],
    dynamic_cidrs: list[str],
) -> tuple[list[str], list[str]]:
    """Return ``(merged_cidrs, newly_added_dynamic_cidrs)`` omitting CIDRs already covered by ``existing_cidrs``."""
    existing_v4: list[ipaddress.IPv4Network] = []
    existing_v6: list[ipaddress.IPv6Network] = []
    for raw in existing_cidrs:
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            continue
        if isinstance(net, ipaddress.IPv4Network):
            existing_v4.append(net)
        else:
            existing_v6.append(net)

    merged = list(existing_cidrs)
    added: list[str] = []
    for raw in dynamic_cidrs:
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            continue
        pool = existing_v4 if isinstance(net, ipaddress.IPv4Network) else existing_v6
        if any(net.subnet_of(ex) for ex in pool):
            continue
        norm = str(net)
        if norm not in merged:
            merged.append(norm)
            added.append(norm)
            pool.append(net)
    return merged, added
