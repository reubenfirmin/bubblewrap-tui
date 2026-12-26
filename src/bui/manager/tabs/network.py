"""Live Network tab widget (listening ports, host exposure, DNS stream, kill switch)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.coordinate import Coordinate
from textual.widgets import Button, Checkbox, DataTable, Static

from bui.core.compartments import Compartment, CompartmentError, save_compartment
from bui.core.net import (
    ExposePortSpec,
    NetControlError,
    PortForwardError,
    connect_instance_net_control,
    expose_instance_port,
    list_instance_forwards,
    parse_expose_port_spec,
    unexpose_instance_port,
)
from bui.core.runtime import (
    InstanceSnapshot,
    ListeningPort,
    format_byte_rate,
    format_bytes,
    inspect_compartment_ports,
)
from bui.manager.inspector_modals import ExposePortModal
from bui.manager.tabs.messages import InspectorStatus, LivePollRequested, RestartRequired

if TYPE_CHECKING:
    from bui.manager.app import CompartmentManagerApp


@dataclass
class NetworkPollData:
    """Thread-safe snapshot of live firewall/DNS state, open ports, and host forwards."""

    net_statuses: list[tuple[InstanceSnapshot, dict[str, Any]]] = field(default_factory=list)
    dns_log_rows: list[tuple[InstanceSnapshot, dict[str, Any]]] = field(default_factory=list)
    listening_ports: list[ListeningPort] = field(default_factory=list)
    live_forwards: dict[str, list[dict[str, Any]]] = field(default_factory=dict)


@dataclass
class PortRow:
    """Unified row displayed in the Network tab's Listening Ports & Forwards table."""

    proto: str
    sandbox_port: int
    sandbox_display: str
    dial_address: str
    process_label: str
    instance_id: str
    network_mode: str
    listening: ListeningPort | None = None
    live_forward: dict[str, Any] | None = None
    static_spec: ExposePortSpec | None = None
    persisted_spec: ExposePortSpec | None = None
    seen_seq: int = 0

    @property
    def row_key(self) -> tuple[str, str, str, int]:
        return (self.instance_id, self.proto, self.sandbox_display, self.sandbox_port)


def poll_network_data(
    snapshots: list[InstanceSnapshot],
    *,
    limit: int = 200,
    proc_root: Path = Path("/proc"),
    running_dir: Path | None = None,
) -> NetworkPollData:
    """Fetch live status, DNS log, listening ports, and active host forwards (thread-safe).

    Uses a single ``status_with_log`` round-trip per controllable instance and
    skips paused instances so frozen cgroups cannot stall.
    """
    net_statuses: list[tuple[InstanceSnapshot, dict[str, Any]]] = []
    dns_log_rows: list[tuple[InstanceSnapshot, dict[str, Any]]] = []
    live_forwards: dict[str, list[dict[str, Any]]] = {}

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
            pass

        fwds = list_instance_forwards(snap.instance, running_dir=running_dir, timeout=0.5)
        if fwds:
            live_forwards[snap.instance.instance_id] = fwds

    dns_log_rows.sort(key=lambda item: float(item[1].get("ts", 0.0)), reverse=True)
    listening_ports = inspect_compartment_ports(snapshots, proc_root=proc_root)
    return NetworkPollData(
        net_statuses=net_statuses,
        dns_log_rows=dns_log_rows,
        listening_ports=listening_ports,
        live_forwards=live_forwards,
    )


class NetworkTab(Vertical):
    """Self-contained live Network observability and control tab."""

    def __init__(self, compartment_name: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self.compartment_name = compartment_name
        self._compartment: Compartment | None = None
        self._snapshots: list[InstanceSnapshot] = []
        self.net_statuses: list[tuple[InstanceSnapshot, dict[str, Any]]] = []
        self.dns_log_rows: list[tuple[InstanceSnapshot, dict[str, Any]]] = []
        self.listening_ports: list[ListeningPort] = []
        self.live_forwards: dict[str, list[dict[str, Any]]] = {}
        self.port_rows: list[PortRow] = []
        self.net_cut: bool = False
        # Track live discovery order so newly opened ports always float to row 0,
        # and cache rendered signatures so unchanged refreshes never disturb scroll.
        self._ports_initialized: bool = False
        self._port_seen_seq: int = 0
        self._port_first_seen: dict[tuple[str, str, str, int, int], int] = {}
        self._last_ports_render_sig: list[tuple[Any, ...]] | None = None
        self._last_dns_render_sig: list[tuple[Any, ...]] | None = None

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield Static("", id="net-summary")
        with Horizontal(id="ports-bar"):
            yield Static("Listening Ports & Host Forwards", id="ports-header")
            yield Button("Expose Port", id="btn-port-expose", variant="primary")
            yield Button("Unexpose", id="btn-port-unexpose", variant="warning")
        yield DataTable(id="ports-table", cursor_type="row", zebra_stripes=True, classes="hidden")
        yield DataTable(id="dns-log-table", cursor_type="row", zebra_stripes=True)
        yield Static("No DNS queries recorded yet.", id="dns-log-empty", classes="hidden")
        with Horizontal(classes="inspector-actions", id="net-actions"):
            yield Button("Cut Network", id="btn-net-toggle-cut", variant="error")
            yield Button("Allow Domain", id="btn-net-allow", variant="success")
            yield Button("Block Domain", id="btn-net-block", variant="error")
            cb = Checkbox("Persist to compartment", value=False, id="net-persist-checkbox")
            cb.tooltip = (
                "When checked, Allow/Block Domain and Expose/Unexpose Port changes are also "
                "saved to compartment.json for future launches (Cut Network is always live-only)."
            )
            yield cb
            yield Button("Refresh", id="btn-net-refresh", variant="default")

    def on_mount(self) -> None:
        self.query_one("#ports-table", DataTable).add_columns(
            "Proto", "Sandbox", "Process", "Host Exposure", "Instance"
        )
        self.query_one("#dns-log-table", DataTable).add_columns(
            "Time", "Hostname", "Status", "Mode", "Instance"
        )

    def _controllable_snapshots(self) -> list[InstanceSnapshot]:
        return [s for s in self._snapshots if s.instance.net_control_socket and s.status != "paused"]

    def _parsed_persisted_specs(self) -> list[ExposePortSpec]:
        if self._compartment is None:
            return []
        specs: list[ExposePortSpec] = []
        for raw in self._compartment.network.expose_ports:
            try:
                specs.append(parse_expose_port_spec(raw))
            except ValueError:
                continue
        return specs

    def _build_port_rows(self) -> list[PortRow]:
        """Combine live listening ports, active live forwards, static forwards, and persisted specs."""
        persisted_specs = self._parsed_persisted_specs()
        persisted_by_sp: dict[int, ExposePortSpec] = {s.sandbox_port: s for s in persisted_specs}

        static_by_inst: dict[str, dict[int, ExposePortSpec]] = {}
        for snap, st in self.net_statuses:
            inst_map: dict[int, ExposePortSpec] = {}
            for raw in st.get("ports", {}).get("static_expose_ports", []):
                try:
                    sp = parse_expose_port_spec(raw)
                    inst_map[sp.sandbox_port] = sp
                except ValueError:
                    continue
            static_by_inst[snap.instance.instance_id] = inst_map

        live_by_inst: dict[str, dict[int, dict[str, Any]]] = {}
        for iid, fwds in self.live_forwards.items():
            live_by_inst[iid] = {int(f["sandbox_port"]): f for f in fwds}

        rows: list[PortRow] = []
        matched_live: set[tuple[str, int]] = set()
        matched_persisted: set[int] = set()
        active_seen_keys: set[tuple[str, str, str, int, int]] = set()

        for lp in self.listening_ports:
            iid = lp.instance_id
            live_fwd = live_by_inst.get(iid, {}).get(lp.port) if lp.base_proto == "tcp" else None
            static_sp = static_by_inst.get(iid, {}).get(lp.port) if lp.base_proto == "tcp" else None
            persisted_sp = persisted_by_sp.get(lp.port) if lp.base_proto == "tcp" else None
            if live_fwd is not None:
                matched_live.add((iid, lp.port))
            if persisted_sp is not None:
                matched_persisted.add(lp.port)

            seen_key = (iid, lp.proto, lp.address, lp.port, lp.inode)
            active_seen_keys.add(seen_key)
            if seen_key not in self._port_first_seen:
                if self._ports_initialized:
                    self._port_seen_seq += 1
                    self._port_first_seen[seen_key] = self._port_seen_seq
                else:
                    self._port_first_seen[seen_key] = 0

            proc_label = (
                f"{lp.process_name} ({lp.pid})" if lp.pid is not None else lp.process_name
            )
            rows.append(
                PortRow(
                    proto=lp.proto,
                    sandbox_port=lp.port,
                    sandbox_display=lp.display_addr,
                    dial_address=lp.dial_address,
                    process_label=proc_label,
                    instance_id=iid,
                    network_mode=lp.network_mode,
                    listening=lp,
                    live_forward=live_fwd,
                    static_spec=static_sp,
                    persisted_spec=persisted_sp,
                    seen_seq=self._port_first_seen[seen_key],
                )
            )

        # Prune closed sockets so a port that closes and reopens later floats to the top
        for stale_key in list(self._port_first_seen):
            if stale_key not in active_seen_keys:
                del self._port_first_seen[stale_key]
        if self._snapshots:
            self._ports_initialized = True

        # Include active live forwards whose sandbox server isn't currently listening
        for iid, fwds in sorted(self.live_forwards.items()):
            for fwd in fwds:
                sp = int(fwd["sandbox_port"])
                if (iid, sp) in matched_live:
                    continue
                persisted_sp = persisted_by_sp.get(sp)
                if persisted_sp is not None:
                    matched_persisted.add(sp)
                rows.append(
                    PortRow(
                        proto="tcp",
                        sandbox_port=sp,
                        sandbox_display=f"sandbox:{sp}",
                        dial_address=str(fwd.get("sandbox_addr", "auto")),
                        process_label="(not listening)",
                        instance_id=iid,
                        network_mode="filter",
                        live_forward=fwd,
                        persisted_spec=persisted_sp,
                    )
                )

        # Include persisted expose_ports not currently listening or live-forwarded
        for pspec in persisted_specs:
            if pspec.sandbox_port in matched_persisted:
                continue
            rows.append(
                PortRow(
                    proto="tcp",
                    sandbox_port=pspec.sandbox_port,
                    sandbox_display=f"sandbox:{pspec.sandbox_port}",
                    dial_address="auto",
                    process_label="(configured)",
                    instance_id="-",
                    network_mode="filter",
                    persisted_spec=pspec,
                )
            )

        def _port_sort_key(r: PortRow) -> tuple[Any, ...]:
            # Tier 0: actively listening or live-forwarded (newest opened first)
            # Tier 1: persisted-only configured ports (not currently listening)
            is_active = r.listening is not None or r.live_forward is not None
            tier = 0 if is_active else 1
            inode = r.listening.inode if r.listening is not None else -1
            created_at = float(r.live_forward.get("created_at", 0.0)) if r.live_forward is not None else 0.0
            if tier == 0:
                return (tier, -r.seen_seq, -inode, -created_at, r.sandbox_port, r.proto, r.instance_id)
            return (tier, r.sandbox_port, r.proto, r.instance_id)

        rows.sort(key=_port_sort_key)
        return rows

    def _format_exposure_cell(self, row: PortRow) -> Text:
        if row.network_mode == "full":
            return Text("● Shared (host net)", style="#38BDF8")
        if row.network_mode == "offline":
            return Text("○ Offline (isolated)", style="dim")
        if row.live_forward is not None:
            label = str(row.live_forward.get("host_label", ""))
            tag = "live, persisted" if row.persisted_spec is not None else "live"
            return Text(f"● {label} ({tag})", style="bold #22C55E")
        if row.static_spec is not None:
            tag = "static, persisted" if row.persisted_spec is not None else "static"
            return Text(f"● {row.static_spec.host_label()} ({tag})", style="#22C55E")
        if row.persisted_spec is not None:
            return Text(f"○ {row.persisted_spec.host_label()} (persisted)", style="#F59E0B")
        return Text("Not exposed", style="dim")

    def render_state(
        self,
        compartment: Compartment | None,
        snapshots: list[InstanceSnapshot],
        *,
        prefetched: NetworkPollData | None = None,
    ) -> None:
        self._compartment = compartment
        self._snapshots = snapshots

        summary_widget = self.query_one("#net-summary", Static)
        ports_header = self.query_one("#ports-header", Static)
        ports_table = self.query_one("#ports-table", DataTable)
        table = self.query_one("#dns-log-table", DataTable)
        empty = self.query_one("#dns-log-empty", Static)
        cut_btn = self.query_one("#btn-net-toggle-cut", Button)

        prev_port_rows = list(self.port_rows)
        prev_port_row = ports_table.cursor_row if ports_table.row_count else 0
        prev_port_key = (
            prev_port_rows[prev_port_row].row_key
            if prev_port_rows and prev_port_row is not None and 0 <= prev_port_row < len(prev_port_rows)
            else None
        )
        prev_port_scroll_x = ports_table.scroll_x
        prev_port_scroll_y = ports_table.scroll_y

        prev_dns_row = table.cursor_row if table.row_count else 0
        prev_dns_scroll_x = table.scroll_x
        prev_dns_scroll_y = table.scroll_y

        if prefetched is not None:
            poll = prefetched
        else:
            poll = poll_network_data(
                snapshots,
                proc_root=self.manager_app.proc_root,
                running_dir=self.manager_app.running_dir,
            )

        self.net_statuses = poll.net_statuses
        self.dns_log_rows = poll.dns_log_rows
        self.listening_ports = poll.listening_ports
        self.live_forwards = poll.live_forwards
        self.port_rows = self._build_port_rows()

        exposed_count = sum(
            1
            for r in self.port_rows
            if r.live_forward is not None or r.static_spec is not None
        )
        listening_count = len(self.listening_ports)
        has_paused_ctrl = any(s.instance.net_control_socket and s.status == "paused" for s in snapshots)

        rx_vals = [s.net_rx_bytes for s in snapshots if s.net_rx_bytes is not None]
        tx_vals = [s.net_tx_bytes for s in snapshots if s.net_tx_bytes is not None]
        rx_rates = [s.net_rx_rate for s in snapshots if s.net_rx_rate is not None]
        tx_rates = [s.net_tx_rate for s in snapshots if s.net_tx_rate is not None]
        traffic_line = ""
        if rx_vals and tx_vals:
            rx_rate_str = format_byte_rate(sum(rx_rates), pending="…") if rx_rates else "…"
            tx_rate_str = format_byte_rate(sum(tx_rates), pending="…") if tx_rates else "…"
            traffic_line = (
                f"\nTraffic: ↓ {rx_rate_str} (total {format_bytes(sum(rx_vals))})"
                f"   |   ↑ {tx_rate_str} (total {format_bytes(sum(tx_vals))})"
            )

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
            text.append(
                f"   |   DNS Filter: {dns_desc}   |   IP/CIDR Filter: {ip_desc}"
                f"   |   Ports: {listening_count} listening, {exposed_count} exposed"
                f"{traffic_line}"
            )
            summary_widget.update(text)
        elif has_paused_ctrl:
            summary_widget.remove_class("net-cut-active")
            cut_btn.label = "Cut Network"
            cut_btn.variant = "error"
            summary_widget.update(
                f"⏸ Compartment is paused — resume to query or modify live network rules.{traffic_line}"
            )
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
                    f"Configured: mode={mode_str}, DNS={dns_str}, IP={ip_str}{traffic_line}"
                )
            else:
                summary_widget.update(f"○ Live network controller inactive.{traffic_line}")

        # Render Listening Ports & Forwards table without disturbing scroll position
        port_cells: list[tuple[PortRow, tuple[Any, ...]]] = [
            (
                prow,
                (
                    prow.proto,
                    prow.sandbox_display,
                    prow.process_label,
                    self._format_exposure_cell(prow),
                    prow.instance_id,
                ),
            )
            for prow in self.port_rows
        ]
        new_ports_sig = [
            (
                prow.row_key,
                cells[0],
                cells[1],
                cells[2],
                cells[3].plain if isinstance(cells[3], Text) else str(cells[3]),
                cells[4],
            )
            for prow, cells in port_cells
        ]

        if self.port_rows:
            ports_header.update(
                f"Listening Ports & Host Forwards ({listening_count} listening, {exposed_count} exposed)"
            )
            ports_table.remove_class("hidden")

            if new_ports_sig != self._last_ports_render_sig:
                prev_keys = [r.row_key for r in prev_port_rows]
                new_keys = [r.row_key for r in self.port_rows]

                if prev_keys == new_keys and ports_table.row_count == len(port_cells):
                    # Same rows in same order (e.g. exposure status toggled): update cells in place
                    for row_idx, (_prow, cells) in enumerate(port_cells):
                        for col_idx, val in enumerate(cells):
                            ports_table.update_cell_at(Coordinate(row_idx, col_idx), val, update_width=True)
                else:
                    ports_table.clear(columns=False)
                    for _prow, cells in port_cells:
                        ports_table.add_row(*cells)

                    # Keep cursor pinned to the same port when user moved off top row;
                    # if user was resting at row 0 & scroll 0, keep cursor at row 0 so a
                    # brand-new port arriving at the top is immediately selected & visible.
                    if prev_port_scroll_y == 0 and prev_port_row == 0:
                        target_port_row = 0
                    elif prev_port_key is not None and prev_port_key in new_keys:
                        target_port_row = new_keys.index(prev_port_key)
                    elif prev_port_row is not None:
                        target_port_row = max(0, min(prev_port_row, len(self.port_rows) - 1))
                    else:
                        target_port_row = 0

                    ports_table.move_cursor(row=target_port_row, animate=False, scroll=False)
                    if prev_port_scroll_y > 0 or prev_port_scroll_x > 0:
                        sx, sy = prev_port_scroll_x, prev_port_scroll_y
                        ports_table.scroll_to(x=sx, y=sy, animate=False, immediate=True, force=True)
                        self.call_after_refresh(
                            lambda: ports_table.scroll_to(x=sx, y=sy, animate=False, immediate=True, force=True)
                        )
                self._last_ports_render_sig = new_ports_sig
        else:
            ports_header.update("Ports: none listening (0 exposed)")
            ports_table.add_class("hidden")
            if self._last_ports_render_sig != []:
                ports_table.clear(columns=False)
                self._last_ports_render_sig = []

        # Render DNS log table without disturbing scroll position when unchanged
        dns_rows_data: list[tuple[str, str, Text, str, str]] = []
        new_dns_sig: list[tuple[Any, ...]] = []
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
            iid = snap.instance.instance_id
            dns_rows_data.append((ts_str, hostname, status_cell, mode, iid))
            new_dns_sig.append((ts_val, hostname, action, mode, iid))

        if self.dns_log_rows:
            empty.add_class("hidden")
            table.remove_class("hidden")
            if new_dns_sig != self._last_dns_render_sig:
                table.clear(columns=False)
                for row_vals in dns_rows_data:
                    table.add_row(*row_vals)
                if prev_dns_row is not None and 0 <= prev_dns_row < len(self.dns_log_rows):
                    table.move_cursor(row=prev_dns_row, animate=False, scroll=False)
                if prev_dns_scroll_y > 0 or prev_dns_scroll_x > 0:
                    dsx, dsy = prev_dns_scroll_x, prev_dns_scroll_y
                    table.scroll_to(x=dsx, y=dsy, animate=False, immediate=True, force=True)
                    self.call_after_refresh(
                        lambda: table.scroll_to(x=dsx, y=dsy, animate=False, immediate=True, force=True)
                    )
                self._last_dns_render_sig = new_dns_sig
        else:
            table.add_class("hidden")
            empty.remove_class("hidden")
            if self._last_dns_render_sig != []:
                table.clear(columns=False)
                self._last_dns_render_sig = []
            if not self.net_statuses:
                empty.update(
                    "No live DNS stream available. Launch this compartment with pasta network filtering to inspect and steer DNS live."
                )
            else:
                empty.update("No DNS queries recorded yet. Waiting for sandbox network activity...")

    def _selected_port_row(self) -> PortRow | None:
        if not self.port_rows:
            return None
        table = self.query_one("#ports-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self.port_rows):
            idx = 0
        return self.port_rows[idx]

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

    def _persist_expose_spec(self, spec: ExposePortSpec) -> None:
        if self._compartment is None:
            return
        cleaned: list[int | str] = []
        for existing in self._compartment.network.expose_ports:
            try:
                ex = parse_expose_port_spec(existing)
                if (ex.bind_addr == spec.bind_addr and ex.host_port == spec.host_port) or (
                    ex.sandbox_port == spec.sandbox_port and ex.bind_addr == spec.bind_addr
                ):
                    continue
            except ValueError:
                pass
            cleaned.append(existing)
        cleaned.append(spec.to_config_value())
        self._compartment.network.expose_ports = cleaned
        save_compartment(self._compartment, base_dir=self.manager_app.base_dir)

    def _unpersist_port(self, sandbox_port: int, *, host_port: int | None = None) -> bool:
        if self._compartment is None:
            return False
        kept: list[int | str] = []
        removed = False
        for existing in self._compartment.network.expose_ports:
            try:
                ex = parse_expose_port_spec(existing)
                if ex.sandbox_port == sandbox_port or (host_port is not None and ex.host_port == host_port):
                    removed = True
                    continue
            except ValueError:
                pass
            kept.append(existing)
        if removed:
            self._compartment.network.expose_ports = kept
            save_compartment(self._compartment, base_dir=self.manager_app.base_dir)
        return removed

    def _snapshot_for_instance(self, instance_id: str) -> InstanceSnapshot | None:
        for snap in self._snapshots:
            if snap.instance.instance_id == instance_id:
                return snap
        return None

    def open_expose_port_modal(self) -> None:
        """Open the Expose Port dialog pre-filled from the selected listening port."""
        row = self._selected_port_row()
        if row is not None:
            if row.network_mode == "full":
                self.post_message(
                    InspectorStatus(f"Port {row.sandbox_port} is already accessible on host (shared host network)")
                )
                return
            if row.network_mode == "offline":
                self.post_message(
                    InspectorStatus("Cannot expose ports from an offline compartment (switch to pasta filter mode)")
                )
                return
            if row.proto.startswith("udp"):
                self.post_message(InspectorStatus("Live host port forwarding currently supports TCP ports only"))
                return

        default_persist = bool(self.query_one("#net-persist-checkbox", Checkbox).value)
        target_snap: InstanceSnapshot | None = None
        if row is not None and row.instance_id != "-":
            target_snap = self._snapshot_for_instance(row.instance_id)
        if target_snap is None:
            controllable = self._controllable_snapshots()
            target_snap = controllable[0] if controllable else None

        default_bind = "127.0.0.1"
        if row is not None and row.persisted_spec is not None:
            default_bind = row.persisted_spec.bind_addr
        elif row is not None and row.listening is not None and row.listening.address == "::1":
            default_bind = "::1"

        default_host_port = (
            row.persisted_spec.host_port
            if (row is not None and row.persisted_spec is not None)
            else (row.sandbox_port if row is not None else None)
        )
        process_hint = f"{row.sandbox_display} ({row.process_label})" if row is not None else ""

        def _on_result(result: dict[str, Any] | None) -> None:
            if result is None:
                return
            spec = ExposePortSpec(
                sandbox_port=int(result["sandbox_port"]),
                host_port=int(result["host_port"]),
                bind_addr=str(result["host_addr"]),
            )
            persist = bool(result["persist"])
            sandbox_addr = str(result.get("sandbox_addr", "auto"))

            live_applied = False
            if target_snap is not None and target_snap.instance.net_control_socket and target_snap.status != "paused":
                try:
                    fwd = expose_instance_port(
                        target_snap.instance,
                        spec.sandbox_port,
                        host_port=spec.host_port,
                        host_addr=spec.bind_addr,
                        sandbox_addr=sandbox_addr,
                        running_dir=self.manager_app.running_dir,
                    )
                    live_applied = True
                    host_label = str(fwd.get("host_label", spec.host_label()))
                except PortForwardError as e:
                    self.post_message(InspectorStatus(f"Error: {e}"))
                    return
            else:
                host_label = spec.host_label()
                if not persist:
                    self.post_message(
                        InspectorStatus(
                            "No active pasta network controller — check 'Persist to compartment' to configure for next launch"
                        )
                    )
                    return

            persisted = False
            if persist:
                try:
                    self._persist_expose_spec(spec)
                    persisted = True
                except CompartmentError as e:
                    self.post_message(InspectorStatus(f"Port exposed live, but failed to persist: {e}"))
                    self.render_state(self._compartment, self._snapshots)
                    return

            self.render_state(self._compartment, self._snapshots)
            if live_applied:
                suffix = " (persisted)" if persisted else " (live)"
                self.post_message(
                    InspectorStatus(f"Exposed sandbox:{spec.sandbox_port} -> {host_label}{suffix}")
                )
            else:
                if self._snapshots:
                    self.post_message(RestartRequired())
                self.post_message(
                    InspectorStatus(f"Saved port exposure sandbox:{spec.sandbox_port} -> {host_label} to compartment")
                )

        self.app.push_screen(
            ExposePortModal(
                sandbox_port=row.sandbox_port if row is not None else None,
                host_port=default_host_port,
                sandbox_addr=row.dial_address if row is not None else "auto",
                default_bind=default_bind,
                default_persist=default_persist,
                process_hint=process_hint,
            ),
            _on_result,
        )

    def unexpose_selected_port(self) -> None:
        """Stop forwarding (and optionally unpersist) the selected port row."""
        row = self._selected_port_row()
        if row is None:
            self.post_message(InspectorStatus("No port selected"))
            return

        persist_checked = bool(self.query_one("#net-persist-checkbox", Checkbox).value)

        if row.live_forward is not None:
            snap = self._snapshot_for_instance(row.instance_id)
            if snap is None:
                self.post_message(InspectorStatus("Instance is no longer running"))
                return
            try:
                unexpose_instance_port(
                    snap.instance,
                    host_port=int(row.live_forward["host_port"]),
                    host_addr=str(row.live_forward["host_addr"]),
                    running_dir=self.manager_app.running_dir,
                )
            except PortForwardError as e:
                self.post_message(InspectorStatus(f"Error: {e}"))
                return

            removed_persisted = False
            if persist_checked:
                try:
                    removed_persisted = self._unpersist_port(
                        row.sandbox_port,
                        host_port=int(row.live_forward["host_port"]),
                    )
                except CompartmentError as e:
                    self.post_message(InspectorStatus(f"Stopped live forward, but failed to update compartment: {e}"))
                    self.render_state(self._compartment, self._snapshots)
                    return

            self.render_state(self._compartment, self._snapshots)
            suffix = " (removed from compartment)" if removed_persisted else " (live)"
            self.post_message(InspectorStatus(f"Unexposed port {row.sandbox_port}{suffix}"))
            return

        if row.static_spec is not None:
            if persist_checked:
                try:
                    self._unpersist_port(row.sandbox_port, host_port=row.static_spec.host_port)
                except CompartmentError as e:
                    self.post_message(InspectorStatus(f"Error: {e}"))
                    return
                self.render_state(self._compartment, self._snapshots)
                self.post_message(RestartRequired())
                self.post_message(
                    InspectorStatus(
                        f"Removed static port {row.sandbox_port} from compartment — restart required to unbind pasta"
                    )
                )
            else:
                self.post_message(
                    InspectorStatus(
                        f"Port {row.sandbox_port} was bound statically at launch — check 'Persist to compartment' and restart to unbind"
                    )
                )
            return

        if row.persisted_spec is not None:
            try:
                self._unpersist_port(row.sandbox_port, host_port=row.persisted_spec.host_port)
            except CompartmentError as e:
                self.post_message(InspectorStatus(f"Error: {e}"))
                return
            self.render_state(self._compartment, self._snapshots)
            self.post_message(
                InspectorStatus(f"Removed configured port {row.sandbox_port} from compartment")
            )
            return

        self.post_message(InspectorStatus(f"Port {row.sandbox_port} is not currently exposed to the host"))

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

    @on(Button.Pressed, "#btn-port-expose")
    def _on_port_expose(self) -> None:
        self.open_expose_port_modal()

    @on(Button.Pressed, "#btn-port-unexpose")
    def _on_port_unexpose(self) -> None:
        self.unexpose_selected_port()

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
