"""Typed ``SandboxConfig`` model composed of explicit section dataclasses."""

from __future__ import annotations

from dataclasses import dataclass, field

from bui.core.model.bound_directory import BoundDirectory
from bui.core.model.network_filter import (
    AuditConfig,
    FilterMode,
    HostnameFilter,
    IPFilter,
    NetworkFilter,
    NetworkMode,
    PortForwarding,
)
from bui.core.model.overlay_config import OverlayConfig
from bui.core.model.sections import (
    DesktopConfig,
    EnvironmentConfig,
    HostnameConfig,
    IsolationConfig,
    NetworkConfig,
    ProcessConfig,
    SectionBase,
    SystemPathsConfig,
    UserConfig,
    VfsConfig,
)
from bui.core.runtime_bindings import RuntimeBindings


class _BackedAuditConfig(AuditConfig):
    """``AuditConfig`` view backed by ``NetworkConfig.max_pcap_bytes`` (#219)."""

    def __init__(self, network: NetworkConfig) -> None:
        self._network = network
        self.pcap_path = None

    @property  # type: ignore[override]
    def max_pcap_bytes(self) -> int:
        return self._network.max_pcap_bytes

    @max_pcap_bytes.setter
    def max_pcap_bytes(self, value: int) -> None:
        self._network.max_pcap_bytes = value


@dataclass
class SandboxConfig:
    """Complete configuration for a bubblewrap sandbox."""

    command: list[str] = field(default_factory=list)
    bound_dirs: list[BoundDirectory] = field(default_factory=list)
    overlays: list[OverlayConfig] = field(default_factory=list)
    drop_caps: set[str] = field(default_factory=set)
    runtime_bindings: RuntimeBindings | None = field(default=None, repr=False)
    git_protection_snapshot: object | None = field(default=None, repr=False)

    # Typed configuration sections
    vfs: VfsConfig = field(default_factory=VfsConfig)
    system_paths: SystemPathsConfig = field(default_factory=SystemPathsConfig)
    user: UserConfig = field(default_factory=UserConfig)
    namespace: IsolationConfig = field(default_factory=IsolationConfig)
    hostname: HostnameConfig = field(default_factory=HostnameConfig)
    process: ProcessConfig = field(default_factory=ProcessConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    desktop: DesktopConfig = field(default_factory=DesktopConfig)
    environment: EnvironmentConfig = field(default_factory=EnvironmentConfig)

    @property
    def network_filter(self) -> NetworkFilter:
        """Build a ``NetworkFilter`` view backed by ``self.network``'s lists.

        Lists are passed by reference so in-place mutations on the returned
        filter stay synchronized with ``self.network``.
        """
        return NetworkFilter(
            mode=NetworkMode(self.network.network_mode),
            hostname_filter=HostnameFilter(
                mode=FilterMode(self.network.hostname_mode),
                hosts=self.network.hostname_hosts,
                deny_hosts=self.network.hostname_deny_hosts,
            ),
            ip_filter=IPFilter(
                mode=FilterMode(self.network.ip_mode),
                cidrs=self.network.ip_cidrs,
            ),
            port_forwarding=PortForwarding(
                expose_ports=self.network.expose_ports,
                host_ports=self.network.host_ports,
            ),
            audit=_BackedAuditConfig(self.network),
            dns_server=self.network.dns_server,
            allow_loopback=self.network.allow_loopback,
        )

    def persisted_sections(self) -> list[SectionBase]:
        """Return all sections persisted in JSON profiles (excludes UI-only ``system_paths``)."""
        return [
            self.vfs,
            self.user,
            self.namespace,
            self.hostname,
            self.process,
            self.network,
            self.desktop,
            self.environment,
        ]

    def all_field_groups(self) -> list[SectionBase]:
        """Return all sections with UI fields for bidirectional TUI sync."""
        return [
            self.vfs,
            self.system_paths,
            self.user,
            self.namespace,
            self.hostname,
            self.process,
            self.network,
            self.desktop,
            self.environment,
        ]

    def get_all_groups(self) -> list[SectionBase]:
        """Return all sections in bwrap serialization order.

        ``environment`` MUST precede ``desktop`` so ``--clearenv`` never wipes
        ``WAYLAND_DISPLAY``, ``XDG_RUNTIME_DIR``, ``DBUS_SESSION_BUS_ADDRESS``,
        or ``PULSE_SERVER`` set by desktop setup.
        """
        return [
            self.vfs,
            self.system_paths,
            self.user,
            self.namespace,
            self.hostname,
            self.process,
            self.network,
            self.environment,
            self.desktop,
        ]

    def build_command(
        self,
        file_map: dict[str, str] | None = None,
        runtime_bindings: RuntimeBindings | None = None,
    ) -> list[str]:
        """Build the complete bwrap command."""
        from bui.core.bwrap import BubblewrapSerializer

        return BubblewrapSerializer(self).serialize(
            file_map,
            runtime_bindings=runtime_bindings,
        )

    def get_virtual_user_data(self) -> list[tuple[str, str]]:
        """Get virtual user file data ``[(content, dest_path), ...]`` for synthetic passwd/group."""
        from bui.core.bwrap import BubblewrapSerializer

        return BubblewrapSerializer(self).get_virtual_user_data()

    def get_explanation(self) -> str:
        """Generate a human-readable explanation of the sandbox."""
        from bui.core.bwrap_display import BubblewrapSummarizer

        return BubblewrapSummarizer(self).summarize()
