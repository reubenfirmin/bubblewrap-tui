"""Compartment Inspector screen for the bui Compartment Manager (T11, T13, T18).

Thin orchestrator composing self-contained tab widgets from
``bui.manager.tabs`` and coordinating live polling, status updates, and
restart-required detection.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rich.text import Text
from textual import events, on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.screen import Screen
from textual.widgets import Button, Footer, Header, Input, Select, Static, TabbedContent, TabPane, TextArea

from bui.core.compartments import Compartment, CompartmentError, load_compartment
from bui.core.desktop import COLOR_HEX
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
from bui.manager.media_ui import MediaSnapshot, read_media_snapshot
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
    MediaTab,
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


INSPECTOR_TAB_IDS: tuple[str, ...] = (
    "tab-processes",
    "tab-network",
    "tab-media",
    "tab-apps",
    "tab-storage",
    "tab-secrets",
    "tab-policy",
)


class CompartmentInspectorScreen(Screen):
    """Tabbed per-compartment live inspector and editor."""

    BINDINGS = [
        Binding("escape", "back", "Back", show=True),
        Binding("b", "back", "Back", show=False),
        Binding("left", "prev_tab", "Prev Tab", show=False, priority=True),
        Binding("right", "next_tab", "Next Tab", show=False, priority=True),
        Binding("a", "net_allow_selected", "Allow Domain", show=True),
        Binding("x", "net_block_selected", "Block Domain", show=True),
        Binding("e", "net_expose_port", "Expose Port", show=True),
        Binding("w", "net_toggle_cut", "Cut/Restore Net", show=True),
        Binding("r", "refresh_inspector", "Refresh", show=True),
    ]

    def __init__(self, compartment_name: str, *, initial_tab: str = "tab-processes") -> None:
        super().__init__()
        self.compartment_name = compartment_name
        self._compartment: Compartment | None = None
        self._snapshots: list[InstanceSnapshot] = []
        self._restart_required: bool = False
        self.active_tab = initial_tab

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
        with Horizontal(id="restart-banner", classes="hidden"):
            yield Static(
                "⚠ Policy/mount changes saved — Restart required to apply to running instance(s).",
                id="restart-banner-text",
            )
            yield Button("Restart Now", id="btn-restart-compartment", variant="warning")

        with TabbedContent(id="inspector-tabs", initial=self.active_tab):
            with TabPane("Processes", id="tab-processes"):
                yield ProcessesTab(id="processes-tab-widget")
            with TabPane("Network", id="tab-network"):
                yield NetworkTab(self.compartment_name, id="network-tab-widget")
            with TabPane("Sound/Camera", id="tab-media"):
                yield MediaTab(id="media-tab-widget")
            with TabPane("Apps & Launchers", id="tab-apps"):
                yield AppsTab(self.compartment_name, id="apps-tab-widget")
            with TabPane("Storage & Mounts", id="tab-storage"):
                yield StorageTab(self.compartment_name, id="storage-tab-widget")
            with TabPane("Secrets", id="tab-secrets"):
                yield SecretsTab(self.compartment_name, id="secrets-tab-widget")
            with TabPane("Policy", id="tab-policy"):
                yield PolicyTab(id="policy-tab-widget")

        yield Static("", id="inspector-status", classes="hidden")
        yield Footer()

    def on_mount(self) -> None:
        self.set_class(self.size.width < 105, "narrow")
        self.set_class(self.size.width < 105, "compact")
        self.refresh_all(reload_form=True)
        if self.manager_app.refresh_interval > 0:
            self.set_interval(self.manager_app.refresh_interval, self._poll_live_views_bg)

    @on(events.Resize)
    def _on_resize(self, event: events.Resize) -> None:
        self.set_class(event.size.width < 105, "narrow")
        self.set_class(event.size.width < 105, "compact")
        if self._compartment is not None:
            self._render_header()

    @on(TabbedContent.TabActivated, "#inspector-tabs")
    def _on_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        self.active_tab = event.pane.id or "tab-processes"
        self.refresh_bindings()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in ("prev_tab", "next_tab") and isinstance(self.focused, (Input, TextArea, Select)):
            return False
        if self.active_tab == "tab-media" and action.startswith("net_"):
            return False
        return super().check_action(action, parameters)

    def _cycle_tab(self, delta: int) -> None:
        tabs = self.query_one("#inspector-tabs", TabbedContent)
        current = tabs.active or self.active_tab or INSPECTOR_TAB_IDS[0]
        try:
            idx = INSPECTOR_TAB_IDS.index(current)
        except ValueError:
            idx = 0
        next_id = INSPECTOR_TAB_IDS[(idx + delta) % len(INSPECTOR_TAB_IDS)]
        tabs.active = next_id
        self.active_tab = next_id
        self.refresh_bindings()

    def action_prev_tab(self) -> None:
        self._cycle_tab(-1)

    def action_next_tab(self) -> None:
        self._cycle_tab(1)

    def _set_status(self, message: str) -> None:
        bar = self.query_one("#inspector-status", Static)
        if not message.strip():
            bar.update("")
            bar.add_class("hidden")
            return
        bar.update(format_status_text(message))
        bar.remove_class("hidden")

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
                restart_btn.refresh(layout=True)
                banner_text.update(
                    "⚠ Changes saved — restart detached app(s) now; exit and reopen interactive shell(s) manually."
                )
            else:
                restart_btn.label = "Restart Now"
                restart_btn.refresh(layout=True)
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

    @property
    def _media_mode(self) -> str:
        return summarize_media_mode(
            [getattr(s.instance, "media_mode", "none") for s in self._snapshots]
        )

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
        is_compact = self.size.width > 0 and self.size.width < 105
        rx_vals = [s.net_rx_bytes for s in self._snapshots if s.net_rx_bytes is not None]
        tx_vals = [s.net_tx_bytes for s in self._snapshots if s.net_tx_bytes is not None]

        if is_compact:
            if pct_vals:
                cpu_compact = format_cpu_percent(sum(pct_vals))
            elif self._snapshots and cpu_vals:
                cpu_compact = "…"
            else:
                cpu_compact = "-"
            net_compact = (
                f" | ↓{format_bytes(sum(rx_vals))} ↑{format_bytes(sum(tx_vals))}"
                if rx_vals and tx_vals
                else ""
            )
            header = Text(no_wrap=True, overflow="ellipsis")
            header.append(f"● {comp.name}", style=f"bold {hex_col}")
            header.append(
                f" | {comp.policy} | {status_text} | {total_procs}p | "
                f"{format_bytes(total_mem)} | {cpu_compact}{net_compact}"
            )
            sep = " | "
        else:
            if pct_vals:
                cpu_str = f"{format_cpu_percent(sum(pct_vals))} ({format_cpu_usec(sum(cpu_vals) if cpu_vals else None)})"
            elif self._snapshots and cpu_vals:
                cpu_str = f"… ({format_cpu_usec(sum(cpu_vals))})"
            else:
                cpu_str = "-"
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
            sep = "   |   "
        disp_mode = highest_risk_display_mode(
            [getattr(s.instance, "display_mode", "none") for s in self._snapshots]
        )
        disp_badge = format_display_mode_badge(disp_mode)
        if disp_badge is not None:
            header.append(f"{sep}Display: ")
            header.append_text(disp_badge)
        media_mode = self._media_mode
        media_badge = format_media_mode_badge(media_mode)
        if media_mode in ("raw", "mixed") and media_badge is not None:
            header.append(f"{sep}Media: ")
            header.append_text(media_badge)
        self.query_one("#inspector-header", Static).update(header)

    def _render_media(self, snapshot: MediaSnapshot) -> None:
        if self._compartment is not None:
            self.query_one(MediaTab).render_state(self._compartment, snapshot, self._media_mode)

    def _poll_live_views(self) -> None:
        self._reload_snapshots()
        self._render_header()
        self._render_media(read_media_snapshot())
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
        self.app.call_from_thread(self._apply_live_poll, snaps, net_data, read_media_snapshot())

    def _apply_live_poll(
        self,
        snaps: list[InstanceSnapshot],
        net_data: NetworkPollData,
        media: MediaSnapshot,
    ) -> None:
        if not self.is_mounted:
            return
        self._snapshots = snaps
        if not self._snapshots:
            self._restart_required = False
        self._render_header()
        self._render_media(media)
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
        self._render_header()
        self._render_media(read_media_snapshot())
        self.query_one("#processes-tab-widget", ProcessesTab).render_snapshots(self._snapshots)
        self.query_one("#network-tab-widget", NetworkTab).render_state(self._compartment, self._snapshots)
        self.query_one("#apps-tab-widget", AppsTab).render_launchers()
        self.query_one("#storage-tab-widget", StorageTab).render_storage(
            self._compartment,
            recalc_usage=recalc_usage,
        )
        self.query_one("#secrets-tab-widget", SecretsTab).render_secrets(
            expected_media_id=self._compartment.media_id if self._compartment is not None else None,
        )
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
        try:
            self._compartment = load_compartment(
                self.compartment_name,
                base_dir=self.manager_app.base_dir,
            )
        except CompartmentError:
            pass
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
