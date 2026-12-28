"""Live Network tab widget (listening ports, host exposure, DNS stream, kill switch)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Checkbox, Static

from bui.core.compartments import Compartment, CompartmentError, update_compartment
from bui.core.net import (
    ExposePortSpec,
    NetControlError,
    PortForwardError,
    connect_instance_net_control,
    expose_instance_port,
    parse_expose_port_spec,
    unexpose_instance_port,
)
from bui.core.runtime import InstanceSnapshot, ListeningPort
from bui.manager.inspector_modals import ExposePortModal
from bui.manager.tabs.messages import InspectorStatus, LivePollRequested, RestartRequired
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
        self._port_tracker = PortOrderTracker()

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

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
        self._compartment = compartment
        self._snapshots = snapshots

        poll = (
            prefetched
            if prefetched is not None
            else poll_network_data(
                snapshots,
                proc_root=self.manager_app.proc_root,
                running_dir=self.manager_app.running_dir,
            )
        )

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
        )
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

    def _persist_dns_state(self, dns_state: dict[str, Any]) -> None:
        if self._compartment is None:
            return

        def _mutate(fresh: Compartment) -> None:
            fresh.network.hostname_mode = str(dns_state.get("mode", "off"))
            fresh.network.extra_hosts = [str(h) for h in dns_state.get("hosts", [])]
            fresh.network.deny_hosts = [str(h) for h in dns_state.get("deny_hosts", [])]
            fresh.network.replace_hosts = True

        self._compartment = update_compartment(
            self._compartment.name,
            _mutate,
            base_dir=self.manager_app.base_dir,
            expected_media_id=self._compartment.media_id,
        )

    def _persist_expose_spec(self, spec: ExposePortSpec) -> None:
        if self._compartment is None:
            return

        def _mutate(fresh: Compartment) -> None:
            cleaned: list[int | str] = []
            for existing in fresh.network.expose_ports:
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
            fresh.network.expose_ports = cleaned

        self._compartment = update_compartment(
            self._compartment.name,
            _mutate,
            base_dir=self.manager_app.base_dir,
            expected_media_id=self._compartment.media_id,
        )

    def _unpersist_port(self, sandbox_port: int, *, host_port: int | None = None) -> bool:
        if self._compartment is None:
            return False
        removed = False

        def _mutate(fresh: Compartment) -> None:
            nonlocal removed
            kept: list[int | str] = []
            for existing in fresh.network.expose_ports:
                try:
                    ex = parse_expose_port_spec(existing)
                    if ex.sandbox_port == sandbox_port or (
                        host_port is not None and ex.host_port == host_port
                    ):
                        removed = True
                        continue
                except ValueError:
                    pass
                kept.append(existing)
            if removed:
                fresh.network.expose_ports = kept

        self._compartment = update_compartment(
            self._compartment.name,
            _mutate,
            base_dir=self.manager_app.base_dir,
            expected_media_id=self._compartment.media_id,
        )
        return removed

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

    def unexpose_selected_port(self) -> None:
        """Stop forwarding (and optionally unpersist) the selected port row."""
        row = self.query_one("#ports-panel", ListeningPortsPanel).selected_row()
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
                        f"Removed auto-forward port {row.sandbox_port} from compartment — restart required to stop pasta auto-forwarding"
                    )
                )
            else:
                self.post_message(
                    InspectorStatus(
                        f"Port {row.sandbox_port} is auto-forwarded by pasta from launch config — check 'Persist to compartment' and restart to remove"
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
        online_snaps = [
            s for s in self._snapshots if getattr(s.instance, "network_mode", "filter") != "offline"
        ]
        controllable = self._controllable_snapshots()
        unmanaged = max(0, len(online_snaps) - len(controllable))
        if not controllable:
            self.post_message(InspectorStatus("No active live network controller for this compartment"))
            return
        hostname = self.query_one("#dns-log-panel", DnsLogPanel).selected_hostname()
        if not hostname:
            self.post_message(InspectorStatus("No DNS query selected"))
            return

        last_status: dict[str, Any] | None = None
        seen_dns_states: set[tuple[str, tuple[str, ...], tuple[str, ...]]] = set()
        applied = 0
        errors: list[str] = []
        for snap in controllable:
            try:
                client = connect_instance_net_control(snap.instance)
                last_status = client.allow_host(hostname) if action == "allow" else client.block_host(hostname)
                dns_info = last_status.get("dns", {}) if isinstance(last_status, dict) else {}
                seen_dns_states.add((
                    str(dns_info.get("mode", "off")),
                    tuple(sorted(str(h) for h in dns_info.get("hosts", []))),
                    tuple(sorted(str(h) for h in dns_info.get("deny_hosts", []))),
                ))
                applied += 1
            except NetControlError as e:
                errors.append(str(e))

        total = len(online_snaps) or len(controllable)
        full_success = last_status is not None and applied == total and not errors and unmanaged == 0
        if last_status is None:
            self.post_message(InspectorStatus(f"Error: {errors[0] if errors else 'Network control failed'}"))
            return

        persisted = False
        persist_note = ""
        dns_disagree = len(seen_dns_states) > 1
        if self.query_one("#net-persist-checkbox", Checkbox).value:
            if full_success and not dns_disagree:
                try:
                    self._persist_dns_state(last_status.get("dns", {}))
                    persisted = True
                except CompartmentError as e:
                    self.post_message(InspectorStatus(f"Live rule applied, but failed to persist: {e}"))
                    self.render_state(self._compartment, self._snapshots)
                    return
            elif dns_disagree:
                persist_note = "; NOT persisted (running instances have differing DNS rules)"
            else:
                persist_note = "; NOT persisted (partial update)"

        verb = "Allowed" if action == "allow" else "Blocked"
        self.render_state(self._compartment, self._snapshots)
        if full_success and not dns_disagree:
            suffix = " (persisted)" if persisted else " (live)"
            self.post_message(InspectorStatus(f"{verb} '{hostname}'{suffix}"))
        elif full_success and dns_disagree:
            self.post_message(
                InspectorStatus(
                    f"{verb} '{hostname}' on all {total} running instance(s){persist_note}"
                )
            )
        else:
            details: list[str] = []
            if unmanaged:
                details.append(f"{unmanaged} unmanaged")
            if errors:
                details.append(f"{len(errors)} failed")
            self.post_message(
                InspectorStatus(
                    f"Partial: {verb.lower()} '{hostname}' on {applied}/{total} running instance(s) "
                    f"({', '.join(details)}{persist_note})"
                )
            )

    def toggle_cut(self) -> None:
        online_snaps = [
            s for s in self._snapshots if getattr(s.instance, "network_mode", "filter") != "offline"
        ]
        controllable = self._controllable_snapshots()
        unmanaged = max(0, len(online_snaps) - len(controllable))
        if not controllable:
            self.post_message(InspectorStatus("No active live network controller for this compartment"))
            return

        target_cut = not self.net_cut
        applied = 0
        failed = 0
        last_err = ""
        for snap in controllable:
            try:
                client = connect_instance_net_control(snap.instance)
                if snap.status == "paused":
                    client.timeout = 0.5
                if target_cut:
                    client.cut_network()
                else:
                    client.restore_network()
                applied += 1
            except NetControlError as e:
                failed += 1
                last_err = str(e)

        self.render_state(self._compartment, self._snapshots)
        total = len(online_snaps) or len(controllable)
        verb = "Cut" if target_cut else "Restored"
        if applied == 0:
            self.post_message(InspectorStatus(f"Error: {last_err or 'Failed to toggle network'}"))
        elif applied == total and failed == 0 and unmanaged == 0:
            self.post_message(
                InspectorStatus(
                    f"{verb} network egress for '{self.compartment_name}' (all {total} running instance(s))"
                )
            )
        else:
            details: list[str] = []
            if unmanaged:
                details.append(f"{unmanaged} unmanaged")
            if failed:
                details.append(f"{failed} failed")
            self.post_message(
                InspectorStatus(
                    f"Partial: {verb.lower()} {applied}/{total} running instance(s) "
                    f"in '{self.compartment_name}' ({', '.join(details)})"
                )
            )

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
