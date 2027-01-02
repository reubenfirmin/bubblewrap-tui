"""Self-contained Network configuration tab widget for ProfileEditorTabs."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Label, RadioButton, RadioSet, Static

from bui.core.model import NetworkMode, groups
from bui.core.net import has_host_dns, validate_cidr
from bui.tui.ui.field_sync import sync_section_from_ui, sync_section_to_ui
from bui.tui.ui.ids import css
from bui.tui.ui.messages import ConfigChanged
from bui.tui.ui.widgets import FilterList, FilterModeRadio, OptionCard, PastaStatus, PortList
import bui.tui.ui.ids as ids

if TYPE_CHECKING:
    from bui.core.model import SandboxConfig

log = logging.getLogger(__name__)


class ConfirmDirectNetworkModal(ModalScreen[bool]):
    """Explicit confirmation dialog before enabling Direct host networking (#355)."""

    CSS = """
    ConfirmDirectNetworkModal {
        align: center middle;
    }

    #direct-net-confirm-dialog {
        width: 72;
        max-width: 94%;
        height: auto;
        background: $surface;
        border: solid $warning;
        padding: 1 2;
    }

    #direct-net-confirm-title {
        text-style: bold;
        color: $warning;
        margin-bottom: 1;
    }

    #direct-net-confirm-body {
        margin-bottom: 1;
    }

    #direct-net-confirm-buttons {
        height: auto;
        align: right middle;
    }

    #direct-net-confirm-buttons Button {
        margin-left: 1;
    }
    """

    BINDINGS = [
        Binding("escape", "cancel", "Cancel"),
    ]

    def __init__(self, *, has_inactive_rules: bool = False) -> None:
        super().__init__()
        self._has_inactive_rules = has_inactive_rules

    def compose(self) -> ComposeResult:
        lines = [
            "Direct mode shares the host network namespace (--share-net) without pasta.",
            "The sandbox will be able to reach host localhost services, LAN/VPN hosts, "
            "abstract Unix sockets, and cloud metadata endpoints.",
        ]
        if self._has_inactive_rules:
            lines.append(
                "\nConfigured IP/CIDR or hostname filtering rules will be INACTIVE in Direct mode."
            )
        with Vertical(id="direct-net-confirm-dialog"):
            yield Label("Enable Direct Host Networking?", id="direct-net-confirm-title", markup=False)
            yield Static("\n".join(lines), id="direct-net-confirm-body", markup=False)
            with Horizontal(id="direct-net-confirm-buttons"):
                yield Button("Cancel", id="direct-net-cancel-btn", variant="default")
                yield Button("Enable Direct", id="direct-net-confirm-btn", variant="warning")

    def action_cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#direct-net-cancel-btn")
    def _on_cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#direct-net-confirm-btn")
    def _on_confirm(self) -> None:
        self.dismiss(True)


class NetworkConfigTab(Vertical):
    """Self-contained tab for network isolation, pasta filtering, and port forwarding."""

    def __init__(self, config: SandboxConfig, **kwargs) -> None:
        super().__init__(**kwargs)
        self._config = config
        self._synced: bool = False
        self._last_isolated_mode: NetworkMode | None = None
        self._record_isolated_mode_from_config()

    def _record_isolated_mode_from_config(self) -> None:
        try:
            mode = NetworkMode(self._config.network.network_mode)
        except ValueError:
            mode = NetworkMode.OFF
        if mode in (NetworkMode.FILTER, NetworkMode.AUDIT):
            self._last_isolated_mode = mode

    def set_config(self, config: SandboxConfig) -> None:
        self._config = config
        self._last_isolated_mode = None
        self._record_isolated_mode_from_config()

    def compose(self) -> ComposeResult:
        net = self._config.network
        is_filter = net.network_mode == NetworkMode.FILTER.value
        is_audit = net.network_mode == NetworkMode.AUDIT.value
        share_net = net.share_net
        has_dns = has_host_dns()

        with VerticalScroll(id=ids.NETWORK_TAB_CONTENT):
            with Horizontal(id="options-grid"):
                # Left column: Network access + mode + hostname filtering
                with Vertical(classes="options-column"):
                    with Container(classes="options-section"):
                        yield Label("Network Access", classes="section-label")
                        yield OptionCard(groups.share_net)
                        with Container(
                            id="full-network-options", classes="" if share_net else "hidden"
                        ):
                            yield OptionCard(groups.bind_resolv_conf)
                            yield OptionCard(groups.bind_ssl_certs)

                    with Container(
                        id="network-mode-section", classes="" if share_net else "hidden"
                    ):
                        with Container(classes="options-section"):
                            yield Label("Network Mode", classes="section-label")
                            with RadioSet(id=ids.NETWORK_MODE_RADIO):
                                yield RadioButton(
                                    "Direct",
                                    value=(not is_filter and not is_audit),
                                    id="network-mode-off",
                                )
                                yield RadioButton(
                                    "Filter",
                                    value=is_filter,
                                    id="network-mode-filter",
                                )
                                yield RadioButton(
                                    "Audit",
                                    value=is_audit,
                                    id="network-mode-audit",
                                )
                            yield PastaStatus()
                            yield Static(
                                "Filter: block/allow traffic with iptables",
                                classes="network-hint",
                                id="filter-hint",
                            )
                            yield Static(
                                "Audit: capture traffic, show summary after exit",
                                classes="network-hint",
                                id="audit-hint",
                            )
                            yield Static(
                                "",
                                classes="network-hint warning hidden",
                                id="direct-mode-rules-warning",
                                markup=False,
                            )

                    with Container(
                        id="filter-options", classes="" if (share_net and is_filter) else "hidden"
                    ):
                        with Container(classes="options-section"):
                            yield Label("Hostname Filtering", classes="section-label")
                            if has_dns:
                                yield Static(
                                    "DNS proxy intercepts lookups at runtime",
                                    classes="network-hint",
                                )
                                yield Static(
                                    "example.com → matches example.com + subdomains\n"
                                    "*.example.com → matches subdomains only",
                                    classes="network-hint",
                                )
                                yield FilterModeRadio(
                                    mode=net.hostname_mode,
                                    on_change=self._on_hostname_mode_change,
                                    radio_id=ids.HOSTNAME_MODE_RADIO,
                                )
                                yield FilterList(
                                    items=net.hostname_hosts,
                                    on_add=self._on_list_mutated,
                                    on_remove=self._on_list_mutated,
                                    placeholder="github.com",
                                    list_id=ids.HOSTNAME_LIST,
                                    input_id=ids.HOSTNAME_INPUT,
                                    add_btn_id=ids.ADD_HOSTNAME_BTN,
                                )
                            else:
                                yield Static(
                                    "No DNS configured on host.\n"
                                    "Hostname filtering unavailable.",
                                    classes="network-hint warning",
                                    id="no-dns-warning",
                                )

                # Right column: Audit info or IP/CIDR filtering + Port forwarding
                with Vertical(classes="options-column"):
                    with Container(
                        id="audit-options-right",
                        classes="" if (share_net and is_audit) else "hidden",
                    ):
                        with Container(classes="options-section"):
                            yield Label("Audit Mode", classes="section-label")
                            yield Static(
                                "Network traffic will be captured to a PCAP file while "
                                "the sandbox is running.\n\n"
                                "Host interface IPs, LAN/RFC1918 ranges (including "
                                "dynamically discovered on-link IPv6 LANs), and cloud "
                                "metadata (169.254.169.254) stay blocked by default while "
                                "public internet traffic is allowed and recorded.\n\n"
                                "When the process exits, foreground and interrupted runs "
                                "print an analyzed summary of contacted hosts and IPs. "
                                "Detached runs retain the private (0600) capture file "
                                "without an automatic exit summary (skipped by bui --clean). "
                                "Capture size is capped while recording (default 100 MiB).",
                                classes="audit-info-text",
                            )

                    with Container(
                        id="filter-options-right",
                        classes="" if (share_net and is_filter) else "hidden",
                    ):
                        with Container(classes="options-section"):
                            yield Label("IP / CIDR Filtering", classes="section-label")
                            yield Static(
                                "Filter by IP or CIDR range (IPv4/IPv6):",
                                classes="network-hint",
                            )
                            yield Static(
                                "Dynamic host/LAN protection: when private networks are "
                                "blacklisted, active host interface IPs and on-link "
                                "IPv4/IPv6 LAN subnets are also auto-blocked at launch.",
                                classes="network-hint",
                                id="dynamic-host-lan-hint",
                            )
                            yield FilterModeRadio(
                                mode=net.ip_mode,
                                on_change=self._on_ip_mode_change,
                                radio_id=ids.IP_MODE_RADIO,
                            )
                            yield FilterList(
                                items=net.ip_cidrs,
                                on_add=self._on_list_mutated,
                                on_remove=self._on_list_mutated,
                                placeholder="10.0.0.0/8",
                                list_id=ids.CIDR_LIST,
                                input_id=ids.CIDR_INPUT,
                                add_btn_id=ids.ADD_CIDR_BTN,
                                validate_fn=validate_cidr,
                            )

                        with Container(classes="options-section"):
                            yield Label("Expose Ports (sandbox → host)", classes="section-label")
                            yield Static(
                                "Make sandbox servers accessible to host:",
                                classes="network-hint",
                            )
                            yield PortList(
                                ports=net.expose_ports,
                                on_add=self._on_list_mutated,
                                on_remove=self._on_list_mutated,
                                list_id=ids.EXPOSE_PORT_LIST,
                                input_id=ids.EXPOSE_PORT_INPUT,
                                add_btn_id=ids.ADD_EXPOSE_PORT_BTN,
                            )

                        with Container(classes="options-section"):
                            yield Label("Host Ports (host → sandbox)", classes="section-label")
                            yield Static(
                                "Access host services from sandbox:",
                                classes="network-hint",
                            )
                            yield PortList(
                                ports=net.host_ports,
                                on_add=self._on_list_mutated,
                                on_remove=self._on_list_mutated,
                                list_id=ids.HOST_PORT_LIST,
                                input_id=ids.HOST_PORT_INPUT,
                                add_btn_id=ids.ADD_HOST_PORT_BTN,
                            )

    def _has_configured_filter_rules(self) -> bool:
        net = self._config.network
        return bool(
            net.hostname_mode != "off"
            or net.ip_mode != "off"
            or net.hostname_hosts
            or net.ip_cidrs
            or net.expose_ports
            or net.host_ports
        )

    def _update_direct_mode_warning(self, *, share_net: bool, mode: NetworkMode) -> None:
        try:
            banner = self.query_one("#direct-mode-rules-warning", Static)
        except NoMatches:
            return
        if share_net and mode == NetworkMode.OFF:
            if self._has_configured_filter_rules():
                banner.update(
                    "Warning: Direct mode shares the host network (--share-net); "
                    "configured IP/DNS rules and port forwards are INACTIVE."
                )
            else:
                banner.update(
                    "Warning: Direct mode shares the host network namespace (--share-net, no pasta filtering)."
                )
            banner.remove_class("hidden")
        else:
            banner.update("")
            banner.add_class("hidden")

    def _select_mode_radio(self, mode: NetworkMode) -> None:
        id_map = {
            NetworkMode.OFF: "network-mode-off",
            NetworkMode.FILTER: "network-mode-filter",
            NetworkMode.AUDIT: "network-mode-audit",
        }
        try:
            radio_set = self.query_one(css(ids.NETWORK_MODE_RADIO), RadioSet)
            target_btn = self.query_one(f"#{id_map[mode]}", RadioButton)
            with radio_set.prevent(RadioButton.Changed, RadioSet.Changed):
                for m, bid in id_map.items():
                    btn = self.query_one(f"#{bid}", RadioButton)
                    with btn.prevent(RadioButton.Changed):
                        btn.value = (m == mode)
                radio_set._pressed_button = target_btn
        except NoMatches:
            pass

    def _sync_mode_panels(self, *, share_net: bool, mode: NetworkMode) -> None:
        try:
            full_net_opts = self.query_one("#full-network-options", Container)
            network_mode_section = self.query_one("#network-mode-section", Container)
            filter_opts = self.query_one("#filter-options", Container)
            filter_opts_right = self.query_one("#filter-options-right", Container)
            audit_opts_right = self.query_one("#audit-options-right", Container)

            if not share_net:
                full_net_opts.add_class("hidden")
                network_mode_section.add_class("hidden")
                filter_opts.add_class("hidden")
                filter_opts_right.add_class("hidden")
                audit_opts_right.add_class("hidden")
                self._update_direct_mode_warning(share_net=False, mode=mode)
                return

            full_net_opts.remove_class("hidden")
            network_mode_section.remove_class("hidden")

            if mode == NetworkMode.FILTER:
                filter_opts.remove_class("hidden")
                filter_opts_right.remove_class("hidden")
                audit_opts_right.add_class("hidden")
            elif mode == NetworkMode.AUDIT:
                filter_opts.add_class("hidden")
                filter_opts_right.add_class("hidden")
                audit_opts_right.remove_class("hidden")
            else:
                filter_opts.add_class("hidden")
                filter_opts_right.add_class("hidden")
                audit_opts_right.add_class("hidden")
            self._update_direct_mode_warning(share_net=True, mode=mode)
        except NoMatches:
            log.debug("Network panel containers not found during visibility sync")

    def sync_from_config(self) -> None:
        """Sync network checkboxes, filter/port lists, radio selection, and panel visibility."""
        sync_section_to_ui(self, self._config.network)
        try:
            mode = NetworkMode(self._config.network.network_mode)
        except ValueError:
            mode = NetworkMode.OFF
        if mode in (NetworkMode.FILTER, NetworkMode.AUDIT):
            self._last_isolated_mode = mode
        self._select_mode_radio(mode)
        self._sync_mode_panels(share_net=self._config.network.share_net, mode=mode)
        self._synced = True

    def sync_to_config(self) -> None:
        """Read network checkboxes into ``config.network``."""
        sync_section_from_ui(self, self._config.network)

    def _on_hostname_mode_change(self, mode: str) -> None:
        prev_mode = self._config.network.hostname_mode
        self._config.network.hostname_mode = mode
        if prev_mode != mode and mode in ("blacklist", "whitelist") and self._config.network.hostname_hosts:
            # Clear inherited/inactive entries when entering an active mode with new semantics (#216).
            self._config.network.hostname_hosts.clear()
            try:
                self.query_one(css(ids.HOSTNAME_LIST), FilterList).refresh_items(
                    self._config.network.hostname_hosts
                )
            except NoMatches:
                pass
        self.post_message(ConfigChanged())

    def _on_ip_mode_change(self, mode: str) -> None:
        prev_mode = self._config.network.ip_mode
        self._config.network.ip_mode = mode
        if prev_mode != mode and mode in ("blacklist", "whitelist") and self._config.network.ip_cidrs:
            # Clear inherited/inactive entries when entering an active mode with new semantics (#216).
            self._config.network.ip_cidrs.clear()
            try:
                self.query_one(css(ids.CIDR_LIST), FilterList).refresh_items(
                    self._config.network.ip_cidrs
                )
            except NoMatches:
                pass
        self.post_message(ConfigChanged())

    def _on_list_mutated(self, _value) -> None:
        self.post_message(ConfigChanged())

    @on(Checkbox.Changed)
    def _on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        event.stop()
        if not self._synced:
            return
        if event.checkbox.id == ids.OPT_NET:
            enabled = event.value
            try:
                resolv = self.query_one(css(ids.OPT_RESOLV_CONF), Checkbox)
                ssl = self.query_one(css(ids.OPT_SSL_CERTS), Checkbox)
                with resolv.prevent(Checkbox.Changed):
                    resolv.value = enabled
                with ssl.prevent(Checkbox.Changed):
                    ssl.value = enabled
            except NoMatches:
                pass
            try:
                cur_mode = NetworkMode(self._config.network.network_mode)
            except ValueError:
                cur_mode = NetworkMode.OFF
            if not enabled:
                # Preserve prior isolated mode (filter/audit) without clobbering it to Direct (#355).
                if cur_mode in (NetworkMode.FILTER, NetworkMode.AUDIT):
                    self._last_isolated_mode = cur_mode
                mode = cur_mode
            else:
                # Restoring network access defaults to the saved isolated mode (or filter),
                # never silently entering Direct host networking (#355).
                if cur_mode in (NetworkMode.FILTER, NetworkMode.AUDIT):
                    mode = cur_mode
                else:
                    mode = self._last_isolated_mode or NetworkMode.FILTER
                    self._config.network.network_mode = mode.value
                self._select_mode_radio(mode)
            self._sync_mode_panels(share_net=enabled, mode=mode)

        self.sync_to_config()
        self.post_message(ConfigChanged())

    def _apply_network_mode(self, mode: NetworkMode) -> None:
        if mode in (NetworkMode.FILTER, NetworkMode.AUDIT):
            self._last_isolated_mode = mode
        self._config.network.network_mode = mode.value
        self._select_mode_radio(mode)
        self._sync_mode_panels(share_net=self._config.network.share_net, mode=mode)
        self.post_message(ConfigChanged())

    @on(RadioSet.Changed, css(ids.NETWORK_MODE_RADIO))
    def _on_network_mode_changed(self, event: RadioSet.Changed) -> None:
        event.stop()
        if not self._synced:
            return
        if event.pressed is None:
            return
        mapping = {
            "network-mode-off": NetworkMode.OFF,
            "network-mode-filter": NetworkMode.FILTER,
            "network-mode-audit": NetworkMode.AUDIT,
        }
        mode = mapping.get(event.pressed.id or "")
        if mode is None:
            return
        try:
            prev_mode = NetworkMode(self._config.network.network_mode)
        except ValueError:
            prev_mode = NetworkMode.FILTER

        if mode == NetworkMode.OFF and prev_mode != NetworkMode.OFF and self._config.network.share_net:
            # Revert radio until user explicitly confirms Direct host networking (#355).
            self._select_mode_radio(prev_mode)

            def _on_confirm(confirmed: bool | None) -> None:
                if confirmed:
                    self._apply_network_mode(NetworkMode.OFF)
                else:
                    self._select_mode_radio(prev_mode)

            self.app.push_screen(
                ConfirmDirectNetworkModal(has_inactive_rules=self._has_configured_filter_rules()),
                _on_confirm,
            )
            return

        self._apply_network_mode(mode)
