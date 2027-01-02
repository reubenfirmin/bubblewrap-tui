"""Live Network tab widget (listening ports, host exposure, DNS stream, kill switch)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Checkbox, Static

from bui.core.compartments import Compartment
from bui.core.fileutils import sanitize_terminal_text
from bui.core.net import (
    ExposePortSpec,
    connect_instance_net_control,
)
from bui.core.runtime import InstanceSnapshot, ListeningPort
from bui.manager.inspector_modals import ExposePortModal
from bui.manager.services import (
    InstanceActionOutcome,
    ManagerContext,
    apply_dns_rule,
    expose_compartment_port,
    toggle_network_cut,
    unexpose_compartment_port,
)
from bui.manager.tabs.messages import (
    InspectorStatus,
    LivePollRequested,
    LiveStateMutated,
    RestartRequired,
)
from bui.manager.tabs.network_models import (
    NetworkPollData,
    PortOrderTracker,
    PortRow,
    format_exposure_cell,
    format_network_summary,
    poll_network_data,
)
from bui.manager.tabs.network_panels import DnsLogPanel, ListeningPortsPanel

if TYPE_CHECKING:
    from bui.manager.app import CompartmentManagerApp

__all__ = [
    "DnsLogPanel",
    "ListeningPortsPanel",
    "NetworkPollData",
    "NetworkTab",
    "PortRow",
    "format_exposure_cell",
    "poll_network_data",
]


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
        self._last_poll_data: NetworkPollData = NetworkPollData()
        self._last_poll_compartment: str | None = None
        self._port_tracker = PortOrderTracker()
        self.last_dns_outcomes: tuple[InstanceActionOutcome, ...] = ()
        self._last_dns_action_ok: bool = True
        self._last_dns_status_note: str = ""

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

    @property
    def ctx(self) -> ManagerContext:
        return ManagerContext.from_app(self.manager_app)

    def compose(self) -> ComposeResult:
        yield Static("", id="net-summary")
        yield ListeningPortsPanel(id="ports-panel")
        yield DnsLogPanel(id="dns-log-panel")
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

    def _controllable_snapshots(self) -> list[InstanceSnapshot]:
        return [s for s in self._snapshots if s.instance.net_control_socket]

    def _snapshot_for_instance(self, instance_id: str) -> InstanceSnapshot | None:
        for snap in self._snapshots:
            if snap.instance.instance_id == instance_id:
                return snap
        return None

    def render_state(
        self,
        compartment: Compartment | None,
        snapshots: list[InstanceSnapshot],
        *,
        prefetched: NetworkPollData | None = None,
    ) -> None:
        """Render the Network tab strictly from a prepared snapshot with zero controller or /proc I/O (#301)."""
        comp_name = compartment.name if compartment is not None else None
        if comp_name != self._last_poll_compartment:
            self._last_poll_data = NetworkPollData()
            self._last_poll_compartment = comp_name
            self.last_dns_outcomes = ()
            self._last_dns_action_ok = True
            self._last_dns_status_note = ""

        self._compartment = compartment
        self._snapshots = snapshots

        if prefetched is not None:
            self._last_poll_data = prefetched
            poll = prefetched
        elif not snapshots:
            self._last_poll_data = NetworkPollData()
            poll = self._last_poll_data
            self.last_dns_outcomes = ()
            self._last_dns_action_ok = True
            self._last_dns_status_note = ""
        else:
            poll = self._last_poll_data

        self.net_statuses = poll.net_statuses
        self.dns_log_rows = poll.dns_log_rows
        self.listening_ports = poll.listening_ports
        self.live_forwards = poll.live_forwards
        self.port_rows = self._port_tracker.build_rows(
            compartment=compartment,
            has_snapshots=bool(snapshots),
            net_statuses=self.net_statuses,
            listening_ports=self.listening_ports,
            live_forwards=self.live_forwards,
        )

        exposed_count = sum(
            1 for r in self.port_rows if r.live_forward is not None or r.static_spec is not None
        )
        listening_count = len(self.listening_ports)

        summary_renderable, self.net_cut = format_network_summary(
            compartment=compartment,
            snapshots=snapshots,
            net_statuses=self.net_statuses,
            listening_count=listening_count,
            exposed_count=exposed_count,
            control_errors=poll.control_errors,
        )
        # Preserve per-instance mixed/failed DNS outcomes across delayed live refreshes (#311 / A13).
        if not self._last_dns_action_ok and self._last_dns_status_note:
            note_text = Text("\nLast DNS update: ", style="bold yellow")
            note_text.append(sanitize_terminal_text(self._last_dns_status_note), style="yellow")
            summary_renderable = Text.assemble(summary_renderable, note_text)
        summary_widget = self.query_one("#net-summary", Static)
        cut_btn = self.query_one("#btn-net-toggle-cut", Button)
        summary_widget.update(summary_renderable)
        if self.net_cut:
            summary_widget.add_class("net-cut-active")
            cut_btn.label = "Restore Network"
            cut_btn.variant = "success"
        else:
            summary_widget.remove_class("net-cut-active")
            cut_btn.label = "Cut Network"
            cut_btn.variant = "error"
        cut_btn.refresh(layout=True)

        self.query_one("#ports-panel", ListeningPortsPanel).update_rows(
            self.port_rows,
            listening_count=listening_count,
            exposed_count=exposed_count,
        )
        self.query_one("#dns-log-panel", DnsLogPanel).update_entries(
            self.dns_log_rows,
            has_net_statuses=bool(self.net_statuses),
        )

    def open_expose_port_modal(self) -> None:
        """Open the Expose Port dialog pre-filled from the selected listening port."""
        row = self.query_one("#ports-panel", ListeningPortsPanel).selected_row()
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
            self._apply_expose_result(result, target_snap)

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

    def _notify_live_mutation(self, updated_compartment: Compartment | None = None) -> None:
        """Invalidate in-flight Inspector polls synchronously and request one shared background refresh (#291, #301)."""
        invalidate = getattr(self.screen, "_invalidate_live_polls", None)
        if callable(invalidate):
            invalidate()
        if updated_compartment is not None and hasattr(self.screen, "_compartment"):
            self.screen._compartment = updated_compartment  # type: ignore[attr-defined]
        self.post_message(LiveStateMutated(updated_compartment=updated_compartment))

    def _apply_expose_result(
        self,
        result: dict[str, Any],
        target_snap: InstanceSnapshot | None,
    ) -> None:
        spec = ExposePortSpec(
            sandbox_port=int(result["sandbox_port"]),
            host_port=int(result["host_port"]),
            bind_addr=str(result["host_addr"]),
        )
        res = expose_compartment_port(
            self._compartment,
            self._snapshots,
            spec,
            sandbox_addr=str(result.get("sandbox_addr", "auto")),
            persist=bool(result["persist"]),
            target_snap=target_snap,
            ctx=self.ctx,
        )
        if res.updated_compartment is not None:
            self._compartment = res.updated_compartment
        if res.live_changed or res.persisted is True:
            if not res.live_changed:
                self.render_state(self._compartment, self._snapshots)
            self._notify_live_mutation(res.updated_compartment)
        if res.restart_required:
            self.post_message(RestartRequired())
        self.post_message(InspectorStatus(res.status_message))

    def unexpose_selected_port(self) -> None:
        """Stop forwarding (and optionally unpersist) the selected port row."""
        row = self.query_one("#ports-panel", ListeningPortsPanel).selected_row()
        if row is None:
            self.post_message(InspectorStatus("No port selected"))
            return

        persist_checked = bool(self.query_one("#net-persist-checkbox", Checkbox).value)
        res = unexpose_compartment_port(
            self._compartment,
            self._snapshots,
            row=row,
            persist=persist_checked,
            ctx=self.ctx,
        )
        if res.updated_compartment is not None:
            self._compartment = res.updated_compartment
        if res.live_changed or res.persisted is True:
            if not res.live_changed:
                self.render_state(self._compartment, self._snapshots)
            self._notify_live_mutation(res.updated_compartment)
        if res.restart_required:
            self.post_message(RestartRequired())
        self.post_message(InspectorStatus(res.status_message))

    def apply_dns_action(self, action: str) -> None:
        hostname = self.query_one("#dns-log-panel", DnsLogPanel).selected_hostname() or ""
        res = apply_dns_rule(
            self._compartment,
            self._snapshots,
            hostname,
            action,
            persist=bool(self.query_one("#net-persist-checkbox", Checkbox).value),
            ctx=self.ctx,
            connect_fn=connect_instance_net_control,
        )
        self.last_dns_outcomes = res.instance_outcomes
        self._last_dns_action_ok = bool(res.ok)
        self._last_dns_status_note = "" if res.ok else res.status_message
        if res.updated_compartment is not None:
            self._compartment = res.updated_compartment
        if not res.ok:
            self.render_state(self._compartment, self._snapshots)
        if res.live_changed or res.persisted is True:
            self._notify_live_mutation(res.updated_compartment)
        self.post_message(InspectorStatus(res.status_message))

    def toggle_cut(self) -> None:
        res = toggle_network_cut(
            self.compartment_name,
            self._snapshots,
            currently_cut=self.net_cut,
            connect_fn=connect_instance_net_control,
            no_controller_msg="No active live network controller for this compartment",
            noun="network egress",
        )
        if res.live_changed:
            self._notify_live_mutation()
        self.post_message(InspectorStatus(res.status_message))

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
