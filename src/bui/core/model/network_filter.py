"""Network filtering model for controlling sandbox network access."""

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class NetworkMode(Enum):
    """Top-level network mode for sandbox."""

    OFF = "off"  # No network isolation via pasta
    FILTER = "filter"  # Network filtering with iptables rules
    AUDIT = "audit"  # Traffic auditing with pcap capture


class FilterMode(Enum):
    """Mode for network filtering."""

    OFF = "off"
    WHITELIST = "whitelist"
    BLACKLIST = "blacklist"


@dataclass
class HostnameFilter:
    """Filter by hostname (resolved to IPv4/IPv6 at launch)."""

    mode: FilterMode = FilterMode.OFF
    hosts: list[str] = field(default_factory=list)  # ["github.com", "registry.npmjs.org"]
    deny_hosts: list[str] = field(default_factory=list)  # Explicit subdomain deny overrides


@dataclass
class IPFilter:
    """Filter by IP address or CIDR range (IPv4 and IPv6)."""

    mode: FilterMode = FilterMode.OFF
    cidrs: list[str] = field(default_factory=list)  # ["10.0.0.0/8", "2001:db8::/32"]


@dataclass
class PortForwarding:
    """Bidirectional port forwarding between host and sandbox."""

    # Ports to expose from sandbox to host (-t)
    # Plain int (8080 -> 127.0.0.1:8080 -> sandbox:8080) or spec string
    # ("18080:8080", "0.0.0.0:8080:8080", "[::1]:8080:8080")
    expose_ports: list[int | str] = field(default_factory=list)

    # Ports to forward from host into sandbox (-T)
    # Host service on port 5432 → accessible in sandbox at localhost:5432
    host_ports: list[int] = field(default_factory=list)


DEFAULT_MAX_PCAP_BYTES = 100 * 1024 * 1024  # Recording & analysis cap (100 MiB)


@dataclass
class AuditConfig:
    """Configuration for network traffic auditing."""

    pcap_path: Path | None = None  # Auto-generated temp file if None
    max_pcap_bytes: int = DEFAULT_MAX_PCAP_BYTES  # Recording & analysis cap (100 MiB)


@dataclass
class NetworkFilter:
    """Top-level network config for a profile.

    Supports two modes via pasta:
    - FILTER: Network filtering with iptables rules
    - AUDIT: Traffic auditing with pcap capture (no filtering)

    Both modes use pasta to provide user-space networking in an
    isolated network namespace.
    """

    mode: NetworkMode = NetworkMode.OFF
    hostname_filter: HostnameFilter = field(default_factory=HostnameFilter)
    ip_filter: IPFilter = field(default_factory=IPFilter)
    port_forwarding: PortForwarding = field(default_factory=PortForwarding)
    audit: AuditConfig = field(default_factory=AuditConfig)
    dns_server: str = ""  # Optional explicit upstream DNS IP (bypasses host /etc/resolv.conf, #201)
    allow_loopback: bool | None = None  # Independent loopback override (True=allow, False=block, #216)

    @property
    def enabled(self) -> bool:
        """Returns True if filtering mode is enabled."""
        return self.mode == NetworkMode.FILTER

    @enabled.setter
    def enabled(self, value: bool) -> None:
        """Set filtering mode on/off."""
        self.mode = NetworkMode.FILTER if value else NetworkMode.OFF

    def requires_pasta(self) -> bool:
        """Returns True if pasta is needed for network isolation.

        Any active FILTER or AUDIT mode requires pasta so Filter mode never
        silently downgrades to shared host networking (``--share-net``) and
        keeps host abstract Unix sockets isolated (#196).
        """
        return self.mode in (NetworkMode.FILTER, NetworkMode.AUDIT)

    def has_any_rules(self) -> bool:
        """Returns True if any filtering rules are configured."""
        return (
            self.hostname_filter.mode != FilterMode.OFF
            or self.ip_filter.mode != FilterMode.OFF
        )

    def has_port_forwards(self) -> bool:
        """Returns True if any port forwarding is configured."""
        return (
            len(self.port_forwarding.expose_ports) > 0
            or len(self.port_forwarding.host_ports) > 0
        )

    def is_audit_mode(self) -> bool:
        """Returns True if audit mode is enabled."""
        return self.mode == NetworkMode.AUDIT

    def is_filter_mode(self) -> bool:
        """Returns True if filter mode is enabled."""
        return self.mode == NetworkMode.FILTER

    def get_filtering_summary(self) -> list[str]:
        """Get human-readable summary lines for network filtering config."""
        lines = []
        if self.hostname_filter.mode.value != "off":
            mode = self.hostname_filter.mode.value
            if self.hostname_filter.hosts:
                hosts = ", ".join(self.hostname_filter.hosts)
            else:
                hosts = "(empty list - blocks all)" if mode == "whitelist" else "(empty list - no effect)"
            lines.append(f"Hostname {mode} (via DNS proxy): {hosts}")
        if self.ip_filter.mode.value != "off":
            mode = self.ip_filter.mode.value
            if self.ip_filter.cidrs:
                cidrs = ", ".join(self.ip_filter.cidrs)
            else:
                cidrs = "(empty list - blocks all)" if mode == "whitelist" else "(empty list - no effect)"
            lines.append(f"IP/CIDR {mode}: {cidrs}")
        if self.dns_server:
            lines.append(f"Upstream DNS server (non-host): {self.dns_server}")
        if self.port_forwarding.expose_ports:
            ports = ", ".join(str(p) for p in self.port_forwarding.expose_ports)
            lines.append(f"Expose ports (sandbox->host): {ports}")
        if self.port_forwarding.host_ports:
            ports = ", ".join(str(p) for p in self.port_forwarding.host_ports)
            lines.append(f"Host ports (host->sandbox): {ports}")
        return lines
