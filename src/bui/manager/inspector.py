"""Compartment Inspector screen for the bui Compartment Manager (T11, T13, T18).

Thin orchestrator composing five self-contained tab widgets from
``bui.manager.tabs`` and coordinating live polling, status updates, and
restart-required detection.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.screen import Screen
from textual.widgets import Button, Footer, Header, Static, TabbedContent, TabPane

from bui.core.compartments import Compartment, CompartmentError, load_compartment
from bui.core.desktop import COLOR_HEX
from bui.core.desktop.pipewire_media import (
    MEDIA_CLASSES,
    MediaPermissions,
    MediaPolicyStatus,
    MediaReadError,
    MediaState,
    PipeWireMediaError,
    check_media_policy_status,
    install_wireplumber_policy,
    read_media_state,
    set_compartment_media_permission,
)
from bui.core.runtime import (
    InstanceSnapshot,
    ProcessInfo,
    format_bytes,
    format_cpu_percent,
    format_cpu_usec,
    inspect_all_running,
    kill_instance,
    kill_pid_in_instance,
)
from bui.manager.inspector_modals import (
    AddMountModal,
    AddShimModal,
    ExposePortModal,
    PolicyEditorModal,
    SandboxAppPickerModal,
    SetSecretModal,
)
from bui.manager.media_ui import (
    MEDIA_LABELS,
    SETUP_CONFIRM_BODY,
    SETUP_CONFIRM_TITLE,
    can_offer_wireplumber_setup,
    format_global_hint,
    format_media_button,
)
from bui.manager.modals import ConfirmActionModal
from bui.manager.models import (
    format_display_mode_badge,
    format_media_mode_badge,
    format_status_text,
    highest_risk_display_mode,
    summarize_media_mode,
)
from bui.manager.tabs import (
    AppsTab,
    CompartmentUpdated,
    InspectorStatus,
    LivePollRequested,
    NetworkPollData,
    NetworkTab,
    PolicyTab,
    PortRow,
    ProcessesTab,
    RefreshRequested,
    RestartRequired,
    SecretsTab,
    StorageTab,
    dir_usage as _dir_usage,
    flatten_process_tree as _flatten_process_tree,
    poll_network_data,
)

if TYPE_CHECKING:
    from bui.manager.app import CompartmentManagerApp

__all__ = [
    "AddMountModal",
    "AddShimModal",
    "CompartmentInspectorScreen",
    "ExposePortModal",
    "PolicyEditorModal",
    "SandboxAppPickerModal",
    "SetSecretModal",
    "_dir_usage",
    "_flatten_process_tree",
    "kill_pid_in_instance",
]


class CompartmentInspectorScreen(Screen):
    """Tabbed per-compartment live inspector and editor."""

    BINDINGS = [
        Binding("escape", "back", "Back", show=True),
        Binding("b", "back", "Back", show=False),
        Binding("a", "net_allow_selected", "Allow Domain", show=True),
        Binding("x", "net_block_selected", "Block Domain", show=True),
        Binding("e", "net_expose_port", "Expose Port", show=True),
        Binding("w", "net_toggle_cut", "Cut/Restore Net", show=True),
        Binding("r", "refresh_inspector", "Refresh", show=True),
    ]

    def __init__(self, compartment_name: str) -> None:
        super().__init__()
        self.compartment_name = compartment_name
        self._compartment: Compartment | None = None
        self._snapshots: list[InstanceSnapshot] = []
        self._restart_required: bool = False
        self._media_status: MediaPolicyStatus = MediaPolicyStatus()
        self._media_state: MediaState | None = MediaState()
        self._media_read_error: str | None = None

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

    @property
    def _proc_rows(self) -> list[tuple[InstanceSnapshot, ProcessInfo]]:
        return self.query_one("#processes-tab-widget", ProcessesTab).proc_rows

    @property
    def _dns_log_rows(self) -> list[tuple[InstanceSnapshot, dict[str, Any]]]:
        return self.query_one("#network-tab-widget", NetworkTab).dns_log_rows

    @property
    def _port_rows(self) -> list[PortRow]:
        return self.query_one("#network-tab-widget", NetworkTab).port_rows

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("", id="inspector-header")
        with Horizontal(id="inspector-media-bar"):
            yield Static("Media (PipeWire):", id="inspector-media-label", classes="media-label")
            yield Button("🔊 Setup", id="btn-insp-speaker", classes="media-btn")
            yield Button("📷 Setup", id="btn-insp-camera", classes="media-btn")
            yield Button("🎤 Setup", id="btn-insp-mic", classes="media-btn")
            yield Static("", id="inspector-media-hint", classes="media-hint")
        with Horizontal(id="restart-banner", classes="hidden"):
            yield Static(
                "⚠ Policy/mount changes saved — Restart required to apply to running instance(s).",
                id="restart-banner-text",
            )
            yield Button("Restart Now", id="btn-restart-compartment", variant="warning")

        with TabbedContent(id="inspector-tabs"):
            with TabPane("Processes", id="tab-processes"):
                yield ProcessesTab(id="processes-tab-widget")
            with TabPane("Network", id="tab-network"):
                yield NetworkTab(self.compartment_name, id="network-tab-widget")
            with TabPane("Apps & Launchers", id="tab-apps"):
                yield AppsTab(self.compartment_name, id="apps-tab-widget")
            with TabPane("Storage & Mounts", id="tab-storage"):
                yield StorageTab(self.compartment_name, id="storage-tab-widget")
            with TabPane("Secrets", id="tab-secrets"):
                yield SecretsTab(self.compartment_name, id="secrets-tab-widget")
            with TabPane("Policy", id="tab-policy"):
                yield PolicyTab(id="policy-tab-widget")

        yield Static("Ready", id="inspector-status")
        yield Footer()

    def on_mount(self) -> None:
        self.refresh_all(reload_form=True)
        if self.manager_app.refresh_interval > 0:
            self.set_interval(self.manager_app.refresh_interval, self._poll_live_views_bg)

    def _set_status(self, message: str) -> None:
        self.query_one("#inspector-status", Static).update(format_status_text(message))

    def _update_restart_banner(self) -> None:
        banner = self.query_one("#restart-banner", Horizontal)
        banner_text = self.query_one("#restart-banner-text", Static)
        restart_btn = self.query_one("#btn-restart-compartment", Button)

        if not (self._restart_required and self._snapshots):
            banner.add_class("hidden")
            return

        restartable = [s for s in self._snapshots if s.instance.detached and s.instance.command]
        attached = [s for s in self._snapshots if not s.instance.detached]

        banner.remove_class("hidden")
        if restartable:
            restart_btn.remove_class("hidden")
            if attached:
                restart_btn.label = "Restart Detached"
                banner_text.update(
                    "⚠ Changes saved — restart detached app(s) now; exit and reopen interactive shell(s) manually."
                )
            else:
                restart_btn.label = "Restart Now"
                banner_text.update(
                    "⚠ Changes saved — Restart required to apply to running app(s)."
                )
        else:
            restart_btn.add_class("hidden")
            banner_text.update(
                "⚠ Changes saved — exit and reopen your running shell session(s) to apply."
            )

    def _reload_snapshots(self) -> None:
        all_snaps = inspect_all_running(
            prune_stale=True,
            running_dir=self.manager_app.running_dir,
            proc_root=self.manager_app.proc_root,
            cgroup_root=self.manager_app.cgroup_root,
        )
        self.manager_app._cpu_tracker.apply_to_snapshots(all_snaps)
        self.manager_app._net_tracker.apply_to_snapshots(all_snaps)
        self._snapshots = [s for s in all_snaps if s.instance.compartment == self.compartment_name]
        if not self._snapshots:
            self._restart_required = False

    def _render_header(self) -> None:
        comp = self._compartment
        if comp is None:
            return
        hex_col = COLOR_HEX.get(comp.color, "#3B82F6")
        if not self._snapshots:
            status_text = "Stopped"
        elif all(s.status == "paused" for s in self._snapshots):
            status_text = "Paused"
        else:
            status_text = "Running"
        total_procs = sum(len(s.processes) for s in self._snapshots)
        total_mem = sum(s.memory_bytes for s in self._snapshots)
        cpu_vals = [s.cpu_usage_usec for s in self._snapshots if s.cpu_usage_usec is not None]
        pct_vals = [s.cpu_percent for s in self._snapshots if s.cpu_percent is not None]
        if pct_vals:
            cpu_str = f"{format_cpu_percent(sum(pct_vals))} ({format_cpu_usec(sum(cpu_vals) if cpu_vals else None)})"
        elif self._snapshots and cpu_vals:
            cpu_str = f"… ({format_cpu_usec(sum(cpu_vals))})"
        else:
            cpu_str = "-"

        rx_vals = [s.net_rx_bytes for s in self._snapshots if s.net_rx_bytes is not None]
        tx_vals = [s.net_tx_bytes for s in self._snapshots if s.net_tx_bytes is not None]
        net_str = (
            f"   |   Net: ↓{format_bytes(sum(rx_vals))} ↑{format_bytes(sum(tx_vals))}"
            if rx_vals and tx_vals
            else ""
        )

        header = Text()
        header.append(f"● {comp.name}", style=f"bold {hex_col}")
        header.append(
            f"   |   Policy: {comp.policy}   |   Status: {status_text}   |   "
            f"Procs: {total_procs}   |   Mem: {format_bytes(total_mem)}   |   CPU: {cpu_str}"
            f"{net_str}"
        )
        disp_mode = highest_risk_display_mode(
            [getattr(s.instance, "display_mode", "none") for s in self._snapshots]
        )
        disp_badge = format_display_mode_badge(disp_mode)
        if disp_badge is not None:
            header.append("   |   Display: ")
            header.append_text(disp_badge)
        media_mode = summarize_media_mode(
            [getattr(s.instance, "media_mode", "none") for s in self._snapshots]
        )
        media_badge = format_media_mode_badge(media_mode)
        if media_badge is not None:
            header.append("   |   Media: ")
            header.append_text(media_badge)
        self.query_one("#inspector-header", Static).update(header)

    def _current_media_id(self) -> str | None:
        return self._compartment.media_id if self._compartment is not None else None

    def _render_media_bar(self) -> None:
        ready = self._media_status.ready
        unknown = self._media_state is None
        media_id = self._current_media_id()
        media_mode = summarize_media_mode(
            [getattr(s.instance, "media_mode", "none") for s in self._snapshots]
        )
        c_perms = (
            self._media_state.compartment_perms(media_id)
            if (self._media_state is not None and media_id is not None)
            else MediaPermissions()
        )
        c_eff = (
            self._media_state.effective(media_id)
            if (self._media_state is not None and media_id is not None)
            else MediaPermissions()
        )
        for mclass in MEDIA_CLASSES:
            btn = self.query_one(f"#btn-insp-{mclass}", Button)
            label, variant = format_media_button(
                mclass,
                ready=ready,
                enabled=c_perms.get(mclass),
                effective=c_eff.get(mclass),
                unknown=unknown,
            )
            btn.label = label
            btn.variant = variant  # type: ignore[assignment]
        self.query_one("#inspector-media-hint", Static).update(
            format_global_hint(
                self._media_status,
                self._media_state,
                read_error=self._media_read_error,
                media_mode=media_mode,
            )
        )

    def _toggle_inspector_media(self, media_class: str) -> None:
        media_id = self._current_media_id()
        if media_id is None:
            self._set_status("Compartment metadata not loaded")
            return
        if not self._media_status.ready:
            if not can_offer_wireplumber_setup(self._media_status):
                self._set_status(f"PipeWire media unavailable: {self._media_status.reason}")
                return

            def _on_confirm(confirmed: bool) -> None:
                if not confirmed:
                    return
                try:
                    _conf, _lua, status = install_wireplumber_policy(restart_service=True)
                except PipeWireMediaError as e:
                    self._set_status(f"Media setup failed: {e}")
                    return
                self._media_status = status
                if not status.ready:
                    self._set_status(f"Media policy not active yet: {status.reason}")
                    self._render_media_bar()
                    return
                try:
                    self._media_state = set_compartment_media_permission(
                        media_id, media_class, True
                    )
                    self._media_read_error = None
                except PipeWireMediaError as e:
                    self._set_status(f"Media policy installed, toggle failed: {e}")
                    self._render_media_bar()
                    return
                self._render_media_bar()
                eff = self._media_state.effective(media_id).get(media_class)
                note = (
                    f" (muted while Global {MEDIA_LABELS[media_class]} is OFF)"
                    if not eff
                    else ""
                )
                self._set_status(
                    f"WirePlumber media policy activated — '{self.compartment_name}' "
                    f"{MEDIA_LABELS[media_class]}: ON{note}"
                )

            self.app.push_screen(
                ConfirmActionModal(
                    SETUP_CONFIRM_TITLE,
                    SETUP_CONFIRM_BODY,
                    confirm_label="Install & Reload",
                    confirm_variant="primary",
                ),
                _on_confirm,
            )
            return

        if self._media_state is None:
            self._set_status(
                f"Cannot toggle {MEDIA_LABELS[media_class]}: live media state unknown "
                f"({self._media_read_error or 'read failed'})"
            )
            return

        current = self._media_state.compartment_perms(media_id).get(media_class)
        new_val = not current
        try:
            self._media_state = set_compartment_media_permission(media_id, media_class, new_val)
            self._media_read_error = None
        except PipeWireMediaError as e:
            self._set_status(f"Error: {e}")
            return
        self._render_media_bar()
        label = "ON" if new_val else "OFF"
        eff = self._media_state.effective(media_id).get(media_class)
        note = (
            f" (muted while Global {MEDIA_LABELS[media_class]} is OFF)"
            if (new_val and not eff)
            else ""
        )
        self._set_status(f"'{self.compartment_name}' {MEDIA_LABELS[media_class]}: {label}{note}")

    def _read_media_pair(self) -> tuple[MediaPolicyStatus, MediaState | None, str | None]:
        status = check_media_policy_status()
        if status.policy_active:
            try:
                return status, read_media_state(raise_on_error=True), None
            except MediaReadError as e:
                return status, None, str(e)
        if status.read_error:
            return status, None, status.read_error
        return status, MediaState(), None

    def _poll_live_views(self) -> None:
        self._reload_snapshots()
        self._media_status, self._media_state, self._media_read_error = self._read_media_pair()
        self._render_header()
        self._render_media_bar()
        self.query_one("#processes-tab-widget", ProcessesTab).render_snapshots(self._snapshots)
        self.query_one("#network-tab-widget", NetworkTab).render_state(self._compartment, self._snapshots)
        self._update_restart_banner()

    @work(thread=True, exclusive=True, group="inspector-poll")
    def _poll_live_views_bg(self) -> None:
        all_snaps = inspect_all_running(
            prune_stale=True,
            running_dir=self.manager_app.running_dir,
            proc_root=self.manager_app.proc_root,
            cgroup_root=self.manager_app.cgroup_root,
        )
        self.manager_app._cpu_tracker.apply_to_snapshots(all_snaps)
        self.manager_app._net_tracker.apply_to_snapshots(all_snaps)
        snaps = [s for s in all_snaps if s.instance.compartment == self.compartment_name]
        net_data = poll_network_data(
            snaps,
            proc_root=self.manager_app.proc_root,
            running_dir=self.manager_app.running_dir,
        )
        media_status, media_state, media_read_error = self._read_media_pair()
        self.app.call_from_thread(
            self._apply_live_poll,
            snaps,
            net_data,
            media_status,
            media_state,
            media_read_error,
        )

    def _apply_live_poll(
        self,
        snaps: list[InstanceSnapshot],
        net_data: NetworkPollData,
        media_status: MediaPolicyStatus | None = None,
        media_state: MediaState | None = None,
        media_read_error: str | None = None,
    ) -> None:
        if not self.is_mounted:
            return
        self._snapshots = snaps
        if media_status is not None:
            self._media_status = media_status
            self._media_state = media_state
            self._media_read_error = media_read_error
        elif media_state is not None:
            self._media_state = media_state
        if not self._snapshots:
            self._restart_required = False
        self._render_header()
        self._render_media_bar()
        self.query_one("#processes-tab-widget", ProcessesTab).render_snapshots(self._snapshots)
        self.query_one("#network-tab-widget", NetworkTab).render_state(
            self._compartment,
            self._snapshots,
            prefetched=net_data,
        )
        self._update_restart_banner()

    def refresh_all(self, *, reload_form: bool = False, recalc_usage: bool = True) -> None:
        """Reload compartment metadata, live snapshots, launchers, mounts, and policy."""
        try:
            self._compartment = load_compartment(
                self.compartment_name,
                base_dir=self.manager_app.base_dir,
            )
        except CompartmentError as e:
            self._set_status(f"Error: {e}")
            return

        self._reload_snapshots()
        self._media_status, self._media_state, self._media_read_error = self._read_media_pair()
        self._render_header()
        self._render_media_bar()
        self.query_one("#processes-tab-widget", ProcessesTab).render_snapshots(self._snapshots)
        self.query_one("#network-tab-widget", NetworkTab).render_state(self._compartment, self._snapshots)
        self.query_one("#apps-tab-widget", AppsTab).render_launchers()
        self.query_one("#storage-tab-widget", StorageTab).render_storage(
            self._compartment,
            recalc_usage=recalc_usage,
        )
        self.query_one("#secrets-tab-widget", SecretsTab).render_secrets()
        if reload_form:
            self.query_one("#policy-tab-widget", PolicyTab).populate(self._compartment)
        self._update_restart_banner()

    # ------------------------------------------------------------------
    # Tab Messages & Screen Actions
    # ------------------------------------------------------------------
    @on(InspectorStatus)
    def _on_tab_status(self, event: InspectorStatus) -> None:
        self._set_status(event.text)

    @on(RestartRequired)
    def _on_tab_restart_required(self, _event: RestartRequired) -> None:
        if self._snapshots:
            self._restart_required = True
            self._update_restart_banner()

    @on(RefreshRequested)
    def _on_tab_refresh(self, event: RefreshRequested) -> None:
        self.refresh_all(reload_form=False, recalc_usage=event.recalc_usage)

    @on(LivePollRequested)
    def _on_tab_live_poll(self, _event: LivePollRequested) -> None:
        self._poll_live_views()

    @on(CompartmentUpdated)
    def _on_tab_compartment_updated(self, event: CompartmentUpdated) -> None:
        self._render_header()
        self.query_one("#storage-tab-widget", StorageTab).render_storage(
            self._compartment,
            recalc_usage=event.recalc_usage,
        )

    def action_back(self) -> None:
        self.manager_app.refresh_compartments(refresh_disk=True)
        self.app.pop_screen()

    def action_refresh_inspector(self) -> None:
        self.refresh_all(reload_form=False)
        self._set_status("Refreshed")

    def action_net_allow_selected(self) -> None:
        self.query_one("#network-tab-widget", NetworkTab).apply_dns_action("allow")

    def action_net_block_selected(self) -> None:
        self.query_one("#network-tab-widget", NetworkTab).apply_dns_action("block")

    def action_net_expose_port(self) -> None:
        self.query_one("#network-tab-widget", NetworkTab).open_expose_port_modal()

    def action_net_toggle_cut(self) -> None:
        self.query_one("#network-tab-widget", NetworkTab).toggle_cut()

    @on(Button.Pressed, "#btn-insp-speaker")
    def _on_btn_insp_speaker(self) -> None:
        self._toggle_inspector_media("speaker")

    @on(Button.Pressed, "#btn-insp-camera")
    def _on_btn_insp_camera(self) -> None:
        self._toggle_inspector_media("camera")

    @on(Button.Pressed, "#btn-insp-mic")
    def _on_btn_insp_mic(self) -> None:
        self._toggle_inspector_media("mic")

    @on(Button.Pressed, "#btn-restart-compartment")
    def _on_restart_compartment(self) -> None:
        restartable = [s for s in self._snapshots if s.instance.detached and s.instance.command]
        if not restartable:
            self._update_restart_banner()
            self._set_status("Interactive shells cannot be restarted remotely — reopen your shell.")
            return
        cmds_to_relaunch = [list(s.instance.command) for s in restartable]
        for snap in restartable:
            kill_instance(
                snap.instance,
                running_dir=self.manager_app.running_dir,
                proc_root=self.manager_app.proc_root,
                cgroup_root=self.manager_app.cgroup_root,
            )
        has_attached = any(not s.instance.detached for s in self._snapshots)
        self._restart_required = has_attached
        for cmd in cmds_to_relaunch:
            self.manager_app._spawn_launcher(self.compartment_name, cmd, detach=True)
        self.refresh_all(reload_form=False)
        self._set_status(f"Restarted {len(cmds_to_relaunch)} detached instance(s) of '{self.compartment_name}'")
