"""Live Network tab widget (DNS stream, allow/block, kill switch) for CompartmentInspectorScreen."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Checkbox, DataTable, Static

from bui.core.compartments import Compartment, CompartmentError, save_compartment
from bui.core.net import NetControlError, connect_instance_net_control
from bui.core.runtime import InstanceSnapshot
from bui.manager.tabs.messages import InspectorStatus, LivePollRequested

if TYPE_CHECKING:
    from bui.manager.app import CompartmentManagerApp


def poll_network_data(
    snapshots: list[InstanceSnapshot],
    *,
    limit: int = 200,
) -> tuple[list[tuple[InstanceSnapshot, dict[str, Any]]], list[tuple[InstanceSnapshot, dict[str, Any]]]]:
    """Fetch live status + recent DNS log entries for all active instances (thread-safe).

    Uses a single ``status_with_log`` round-trip per instance and skips paused
    instances so frozen cgroups cannot stall.
    """
    net_statuses: list[tuple[InstanceSnapshot, dict[str, Any]]] = []
    dns_log_rows: list[tuple[InstanceSnapshot, dict[str, Any]]] = []

    controllable = [s for s in snapshots if s.instance.net_control_socket and s.status != "paused"]
    for snap in controllable:
        try:
            client = connect_instance_net_control(snap.instance)
            client.timeout = 0.75
            st, entries = client.status_with_log(limit=limit)
            net_statuses.append((snap, st))
            for entry in entries:
                dns_log_rows.append((snap, entry))
        except NetControlError:
            continue

    dns_log_rows.sort(key=lambda item: float(item[1].get("ts", 0.0)), reverse=True)
    return net_statuses, dns_log_rows


class NetworkTab(Vertical):
    """Self-contained live Network observability and control tab."""

    def __init__(self, compartment_name: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self.compartment_name = compartment_name
        self._compartment: Compartment | None = None
        self._snapshots: list[InstanceSnapshot] = []
        self.net_statuses: list[tuple[InstanceSnapshot, dict[str, Any]]] = []
        self.dns_log_rows: list[tuple[InstanceSnapshot, dict[str, Any]]] = []
        self.net_cut: bool = False

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield Static("", id="net-summary")
        yield DataTable(id="dns-log-table", cursor_type="row", zebra_stripes=True)
        yield Static("No DNS queries recorded yet.", id="dns-log-empty", classes="hidden")
        with Horizontal(classes="inspector-actions", id="net-actions"):
            yield Button("Cut Network", id="btn-net-toggle-cut", variant="error")
            yield Button("Allow Domain", id="btn-net-allow", variant="success")
            yield Button("Block Domain", id="btn-net-block", variant="error")
            yield Checkbox("Persist to compartment", value=False, id="net-persist-checkbox")
            yield Button("Refresh", id="btn-net-refresh", variant="default")

    def on_mount(self) -> None:
        self.query_one("#dns-log-table", DataTable).add_columns(
            "Time", "Hostname", "Status", "Mode", "Instance"
        )

    def _controllable_snapshots(self) -> list[InstanceSnapshot]:
        return [s for s in self._snapshots if s.instance.net_control_socket and s.status != "paused"]

    def render_state(
        self,
        compartment: Compartment | None,
        snapshots: list[InstanceSnapshot],
        *,
        prefetched: tuple[
            list[tuple[InstanceSnapshot, dict[str, Any]]],
            list[tuple[InstanceSnapshot, dict[str, Any]]],
        ]
        | None = None,
    ) -> None:
        self._compartment = compartment
        self._snapshots = snapshots

        summary_widget = self.query_one("#net-summary", Static)
        table = self.query_one("#dns-log-table", DataTable)
        empty = self.query_one("#dns-log-empty", Static)
        cut_btn = self.query_one("#btn-net-toggle-cut", Button)

        prev_row = table.cursor_row if table.row_count else 0

        if prefetched is not None:
            self.net_statuses, self.dns_log_rows = prefetched
        else:
            self.net_statuses, self.dns_log_rows = poll_network_data(snapshots)
        has_paused_ctrl = any(s.instance.net_control_socket and s.status == "paused" for s in snapshots)

        self.net_cut = False
        if self.net_statuses:
            self.net_cut = any(bool(st.get("cut")) for _, st in self.net_statuses)
            first_st = self.net_statuses[0][1]
            fw = first_st.get("firewall", {})
            dns = first_st.get("dns", {})
            ip_mode = fw.get("ip_mode", "off")
            ip_cidrs = fw.get("ip_cidrs", [])
            dns_mode = dns.get("mode", "off")
            dns_hosts = dns.get("hosts", [])

            ip_desc = (
                f"{ip_mode} ({', '.join(ip_cidrs[:4])}{'...' if len(ip_cidrs) > 4 else ''})"
                if ip_cidrs
                else ip_mode
            )
            dns_desc = (
                f"{dns_mode} ({', '.join(dns_hosts[:4])}{'...' if len(dns_hosts) > 4 else ''})"
                if dns_hosts
                else dns_mode
            )

            text = Text()
            if self.net_cut:
                text.append("⛔ NETWORK CUT", style="bold #EF4444")
                summary_widget.add_class("net-cut-active")
                cut_btn.label = "Restore Network"
                cut_btn.variant = "success"
            else:
                text.append("● NETWORK ACTIVE", style="bold #22C55E")
                summary_widget.remove_class("net-cut-active")
                cut_btn.label = "Cut Network"
                cut_btn.variant = "error"
            text.append(f"   |   DNS Filter: {dns_desc}   |   IP/CIDR Filter: {ip_desc}")
            summary_widget.update(text)
        elif has_paused_ctrl:
            summary_widget.remove_class("net-cut-active")
            cut_btn.label = "Cut Network"
            cut_btn.variant = "error"
            summary_widget.update("⏸ Compartment is paused — resume to query or modify live network rules.")
        else:
            summary_widget.remove_class("net-cut-active")
            cut_btn.label = "Cut Network"
            cut_btn.variant = "error"
            if compartment is not None:
                net = compartment.network
                mode_str = (
                    "offline"
                    if net.share_net is False
                    else (net.network_mode or "policy default")
                )
                dns_str = (
                    f"{net.hostname_mode or 'policy'} ({', '.join(net.extra_hosts)})"
                    if net.extra_hosts
                    else (net.hostname_mode or "policy")
                )
                ip_str = (
                    f"{net.ip_mode or 'policy'} ({', '.join(net.extra_cidrs)})"
                    if net.extra_cidrs
                    else (net.ip_mode or "policy")
                )
                summary_widget.update(
                    f"○ Live network controller inactive (requires running pasta filter)   |   "
                    f"Configured: mode={mode_str}, DNS={dns_str}, IP={ip_str}"
                )
            else:
                summary_widget.update("○ Live network controller inactive.")

        table.clear(columns=False)
        for snap, entry in self.dns_log_rows:
            ts_val = float(entry.get("ts", 0.0))
            ts_str = datetime.fromtimestamp(ts_val).strftime("%H:%M:%S") if ts_val > 0 else "-"
            hostname = str(entry.get("hostname", ""))
            action = str(entry.get("action", "allow"))
            status_cell = (
                Text("✗ blocked", style="bold #EF4444")
                if action == "block"
                else Text("✓ allowed", style="bold #22C55E")
            )
            mode = str(entry.get("mode", "off"))
            table.add_row(ts_str, hostname, status_cell, mode, snap.instance.instance_id)

        if self.dns_log_rows:
            empty.add_class("hidden")
            table.remove_class("hidden")
            if prev_row is not None and 0 <= prev_row < len(self.dns_log_rows):
                table.move_cursor(row=prev_row)
        else:
            table.add_class("hidden")
            empty.remove_class("hidden")
            if not self.net_statuses:
                empty.update(
                    "No live DNS stream available. Launch this compartment with pasta network filtering to inspect and steer DNS live."
                )
            else:
                empty.update("No DNS queries recorded yet. Waiting for sandbox network activity...")

    def _selected_dns_hostname(self) -> str | None:
        if not self.dns_log_rows:
            return None
        table = self.query_one("#dns-log-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self.dns_log_rows):
            idx = 0
        hostname = str(self.dns_log_rows[idx][1].get("hostname", "")).strip()
        return hostname or None

    def _persist_dns_state(self, dns_state: dict[str, Any]) -> None:
        if self._compartment is None:
            return
        self._compartment.network.hostname_mode = str(dns_state.get("mode", "off"))
        self._compartment.network.extra_hosts = [str(h) for h in dns_state.get("hosts", [])]
        save_compartment(self._compartment, base_dir=self.manager_app.base_dir)

    def apply_dns_action(self, action: str) -> None:
        controllable = self._controllable_snapshots()
        if not controllable:
            self.post_message(InspectorStatus("No active live network controller for this compartment"))
            return
        hostname = self._selected_dns_hostname()
        if not hostname:
            self.post_message(InspectorStatus("No DNS query selected"))
            return

        last_status: dict[str, Any] | None = None
        errors: list[str] = []
        for snap in controllable:
            try:
                client = connect_instance_net_control(snap.instance)
                last_status = client.allow_host(hostname) if action == "allow" else client.block_host(hostname)
            except NetControlError as e:
                errors.append(str(e))

        if last_status is None:
            self.post_message(InspectorStatus(f"Error: {errors[0] if errors else 'Network control failed'}"))
            return

        persisted = False
        if self.query_one("#net-persist-checkbox", Checkbox).value:
            try:
                self._persist_dns_state(last_status.get("dns", {}))
                persisted = True
            except CompartmentError as e:
                self.post_message(InspectorStatus(f"Live rule applied, but failed to persist: {e}"))
                self.render_state(self._compartment, self._snapshots)
                return

        verb = "Allowed" if action == "allow" else "Blocked"
        suffix = " (persisted)" if persisted else " (live)"
        self.render_state(self._compartment, self._snapshots)
        self.post_message(InspectorStatus(f"{verb} '{hostname}'{suffix}"))

    def toggle_cut(self) -> None:
        controllable = self._controllable_snapshots()
        if not controllable:
            self.post_message(InspectorStatus("No active live network controller for this compartment"))
            return

        target_cut = not self.net_cut
        applied = 0
        last_err = ""
        for snap in controllable:
            try:
                client = connect_instance_net_control(snap.instance)
                if target_cut:
                    client.cut_network()
                else:
                    client.restore_network()
                applied += 1
            except NetControlError as e:
                last_err = str(e)

        self.render_state(self._compartment, self._snapshots)
        if applied == 0:
            self.post_message(InspectorStatus(f"Error: {last_err or 'Failed to toggle network'}"))
        elif target_cut:
            self.post_message(InspectorStatus(f"Cut network egress for '{self.compartment_name}'"))
        else:
            self.post_message(InspectorStatus(f"Restored network egress for '{self.compartment_name}'"))

    @on(Button.Pressed, "#btn-net-refresh")
    def _on_refresh(self) -> None:
        self.post_message(LivePollRequested())
        self.post_message(InspectorStatus("Refreshed live network status"))

    @on(Button.Pressed, "#btn-net-toggle-cut")
    def _on_toggle_cut(self) -> None:
        self.toggle_cut()

    @on(Button.Pressed, "#btn-net-allow")
    def _on_allow(self) -> None:
        self.apply_dns_action("allow")

    @on(Button.Pressed, "#btn-net-block")
    def _on_block(self) -> None:
        self.apply_dns_action("block")
