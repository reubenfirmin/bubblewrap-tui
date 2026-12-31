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
from bui.core.fileutils import sanitize_terminal_text
from bui.core.runtime import (
    InstanceSnapshot,
    ProcessInfo,
    RuntimeControlError,
    format_bytes,
    format_cpu_percent,
    format_cpu_usec,
    kill_instance,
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
from bui.manager.services import ManagerContext
from bui.manager.tabs import (
    AppsTab,
    CompartmentUpdated,
    InspectorStatus,
    LivePollRequested,
    LiveStateMutated,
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
from bui.tui.ui.responsive import COMPACT_UI_WIDTH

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
        self._poll_generation: int = 0
        self._poll_in_flight: bool = False
        self._compartment_name: str = compartment_name
        self._compartment: Compartment | None = None
        self._snapshots: list[InstanceSnapshot] = []
        self._restart_required: bool = False
        self._restart_failed_message: str | None = None
        self.active_tab = initial_tab

    @property
    def compartment_name(self) -> str:
        return self._compartment_name

    @compartment_name.setter
    def compartment_name(self, value: str) -> None:
        prev = getattr(self, "_compartment_name", None)
        self._compartment_name = value
        if prev is not None and prev != value:
            self._invalidate_live_polls()

    def _invalidate_live_polls(self) -> int:
        """Advance and return the poll generation token, discarding older in-flight reads (#291)."""
        self._poll_generation += 1
        self._poll_in_flight = False
        return self._poll_generation

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

    @property
    def ctx(self) -> ManagerContext:
        return ManagerContext.from_app(self.manager_app)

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
        self.set_class(self.size.width < COMPACT_UI_WIDTH, "narrow")
        self.set_class(self.size.width < COMPACT_UI_WIDTH, "compact")
        self.refresh_all(reload_form=True)
        if self.manager_app.refresh_interval > 0:
            self.set_interval(self.manager_app.refresh_interval, self._poll_live_views)

    def on_unmount(self) -> None:
        self._invalidate_live_polls()

    @on(events.Resize)
    def _on_resize(self, event: events.Resize) -> None:
        self.set_class(event.size.width < COMPACT_UI_WIDTH, "narrow")
        self.set_class(event.size.width < COMPACT_UI_WIDTH, "compact")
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

    def _set_status(
        self,
        message: str,
        *,
        trusted_log_uri: str | None = None,
    ) -> None:
        bar = self.query_one("#inspector-status", Static)
        if not message.strip():
            bar.update("")
            bar.remove_class("status-error")
            bar.add_class("hidden")
            return
        bar.update(format_status_text(message, trusted_log_uri=trusted_log_uri))
        if message.startswith(("Error", "Blocked")):
            bar.add_class("status-error")
        else:
            bar.remove_class("status-error")
        bar.remove_class("hidden")

    def _update_restart_banner(self) -> None:
        banner = self.query_one("#restart-banner", Horizontal)
        banner_text = self.query_one("#restart-banner-text", Static)
        restart_btn = self.query_one("#btn-restart-compartment", Button)

        if self._restart_failed_message:
            banner.remove_class("hidden")
            banner_text.update(Text(sanitize_terminal_text(self._restart_failed_message)))
            restartable = [s for s in self._snapshots if s.instance.detached and s.instance.command]
            if restartable:
                restart_btn.label = "Restart Now"
                restart_btn.refresh(layout=True)
                restart_btn.remove_class("hidden")
            else:
                restart_btn.add_class("hidden")
            return

        if not (self._restart_required and self._snapshots):
            banner.add_class("hidden")
            return

        restartable = [s for s in self._snapshots if s.instance.detached and s.instance.command]
        overridden = [s for s in restartable if s.instance.has_custom_overrides]
        attached = [s for s in self._snapshots if not s.instance.detached]

        banner.remove_class("hidden")
        if restartable:
            restart_btn.remove_class("hidden")
            if overridden:
                reasons = sorted({sanitize_terminal_text(r) for s in overridden for r in s.instance.custom_override_reasons})
                reason_str = f" ({', '.join(reasons)})" if reasons else ""
                restart_btn.label = "Restart Now"
                restart_btn.refresh(layout=True)
                banner_text.update(
                    Text(
                        f"⚠ Changes saved — running detached app(s) use non-reproducible CLI overrides{reason_str}; "
                        "relaunch manually to preserve them."
                    )
                )
            elif attached:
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
        self._snapshots = self.manager_app._sampler.sample_compartment_snapshots(
            self.ctx, self.compartment_name
        )
        if not self._snapshots and not self._restart_failed_message:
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
        is_compact = self.size.width > 0 and self.size.width < COMPACT_UI_WIDTH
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
            header.append(f"● {sanitize_terminal_text(comp.name)}", style=f"bold {hex_col}")
            header.append(
                f" | {sanitize_terminal_text(comp.policy)} | {status_text} | {total_procs}p | "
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
            header.append(f"● {sanitize_terminal_text(comp.name)}", style=f"bold {hex_col}")
            header.append(
                f"   |   Policy: {sanitize_terminal_text(comp.policy)}   |   Status: {status_text}   |   "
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
        unenforced: dict[str, str] = {}
        for snap in self._snapshots:
            r_limits = getattr(snap.instance, "resource_limits", None)
            if r_limits and not bool(getattr(snap.instance, "limits_enforced", True)):
                for k, v in r_limits.items():
                    unenforced.setdefault(k, v)
        if unenforced:
            header.append(f"{sep}")
            if is_compact:
                header.append("⚠ Limits unenforced", style="bold #F59E0B")
            else:
                lim_desc = sanitize_terminal_text(
                    ", ".join(f"{k}={v}" for k, v in unenforced.items())
                )
                header.append(
                    f"⚠ Limits UNENFORCED (no systemd: {lim_desc})",
                    style="bold #F59E0B",
                )
        self.query_one("#inspector-header", Static).update(header)

    def _render_media(self, snapshot: MediaSnapshot) -> None:
        if self._compartment is not None:
            self.query_one(MediaTab).render_state(self._compartment, snapshot, self._media_mode)

    def _poll_live_views(self) -> None:
        """Schedule a periodic live refresh, coalescing while a poll is already in flight (#291, #301)."""
        self._request_live_poll(coalesce=True)

    def _request_live_poll(self, *, coalesce: bool = False) -> None:
        if coalesce and self._poll_in_flight:
            return
        gen = self._invalidate_live_polls()
        self._poll_in_flight = True
        self._poll_live_views_bg(generation=gen, compartment_name=self.compartment_name)

    def _mark_poll_finished(self, generation: int) -> None:
        if generation == self._poll_generation:
            self._poll_in_flight = False

    @work(thread=True, exclusive=True, group="inspector-poll")
    def _poll_live_views_bg(
        self,
        *,
        generation: int | None = None,
        compartment_name: str | None = None,
    ) -> None:
        gen = generation if generation is not None else self._invalidate_live_polls()
        target_comp = compartment_name if compartment_name is not None else self.compartment_name
        try:
            snaps = self.manager_app._sampler.sample_compartment_snapshots(
                self.ctx, target_comp
            )
            net_data = poll_network_data(
                snaps,
                proc_root=self.ctx.proc_root,
                running_dir=self.ctx.running_dir,
            )
            media = read_media_snapshot()
            try:
                self.app.call_from_thread(
                    self._apply_live_poll,
                    snaps,
                    net_data,
                    media,
                    generation=gen,
                    compartment_name=target_comp,
                )
            except RuntimeError:
                pass
        finally:
            try:
                self.app.call_from_thread(self._mark_poll_finished, gen)
            except RuntimeError:
                pass

    def _apply_live_poll(
        self,
        snaps: list[InstanceSnapshot],
        net_data: NetworkPollData,
        media: MediaSnapshot,
        *,
        generation: int | None = None,
        compartment_name: str | None = None,
    ) -> None:
        if generation is None or generation == self._poll_generation:
            self._poll_in_flight = False
        if not self.is_mounted or self not in self.app.screen_stack:
            return
        if generation is not None and generation < self._poll_generation:
            return
        if compartment_name is not None and compartment_name != self.compartment_name:
            return
        self._snapshots = snaps
        if not self._snapshots and not self._restart_failed_message:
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
        """Reload compartment metadata locally and schedule live views on the shared background worker (#301)."""
        self._invalidate_live_polls()
        try:
            self._compartment = load_compartment(
                self.compartment_name,
                base_dir=self.manager_app.base_dir,
            )
        except CompartmentError as e:
            self._set_status(f"Error: {e}")
            return

        self._render_header()
        self.query_one("#processes-tab-widget", ProcessesTab).render_snapshots(self._snapshots)
        self.query_one("#network-tab-widget", NetworkTab).render_state(
            self._compartment,
            self._snapshots,
        )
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
        self._request_live_poll()

    # ------------------------------------------------------------------
    # Tab Messages & Screen Actions
    # ------------------------------------------------------------------
    @on(InspectorStatus)
    def _on_tab_status(self, event: InspectorStatus) -> None:
        self._set_status(event.text)

    @on(RestartRequired)
    def _on_tab_restart_required(self, _event: RestartRequired) -> None:
        if self._snapshots:
            self._restart_failed_message = None
            self._restart_required = True
            self._update_restart_banner()

    @on(RefreshRequested)
    def _on_tab_refresh(self, event: RefreshRequested) -> None:
        self.refresh_all(reload_form=False, recalc_usage=event.recalc_usage)

    @on(LivePollRequested)
    def _on_tab_live_poll(self, _event: LivePollRequested) -> None:
        self._request_live_poll()

    @on(LiveStateMutated)
    def _on_tab_live_state_mutated(self, event: LiveStateMutated) -> None:
        if event.updated_compartment is not None:
            self._compartment = event.updated_compartment
        self._request_live_poll()

    @on(CompartmentUpdated)
    def _on_tab_compartment_updated(self, event: CompartmentUpdated) -> None:
        self._invalidate_live_polls()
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
        self._invalidate_live_polls()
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

    def _build_restart_preview_message(
        self,
        restartable: list[InstanceSnapshot],
    ) -> str:
        """Build pre-restart effective permissions summary for confirmation (#324)."""
        from bui.core.launch import preview_compartment_permissions

        attached_count = sum(1 for s in self._snapshots if not s.instance.detached)
        unavailable: list[str] = []
        if attached_count:
            unavailable.append(
                f"{attached_count} interactive shell(s) will NOT be restarted remotely"
            )

        blocks: list[str] = [
            f"Restart {len(restartable)} detached instance(s) of '{self.compartment_name}' "
            "with the following effective permissions:"
        ]
        for idx, snap in enumerate(restartable, start=1):
            inst = snap.instance
            cmd_str = " ".join(inst.command)
            blocks.append(f"\n[{idx}] Command: {cmd_str}")
            try:
                preview = preview_compartment_permissions(
                    self.compartment_name,
                    command=list(inst.command),
                    base_dir=self.manager_app.base_dir,
                    profiles_dir=self.manager_app.profiles_dir,
                    bind_cwd=False,
                    no_secrets=bool(inst.no_secrets),
                    secret_names=list(inst.secret_names) or None,
                    unavailable_restart_settings=unavailable if idx == len(restartable) else (),
                )
                blocks.extend(f"  {line}" for line in preview.format_lines(compact=False))
            except Exception as e:
                blocks.append(f"  Effective permissions unavailable: {e}")
                if unavailable and idx == len(restartable):
                    blocks.append(f"  Unavailable on restart: {', '.join(unavailable)}")
        return "\n".join(blocks)

    @on(Button.Pressed, "#btn-restart-compartment")
    def _on_restart_compartment(self) -> None:
        from bui.manager.modals import ConfirmActionModal

        restartable = [s for s in self._snapshots if s.instance.detached and s.instance.command]
        if not restartable:
            self._update_restart_banner()
            self._set_status("Interactive shells cannot be restarted remotely — reopen your shell.")
            return

        overridden = [s for s in restartable if s.instance.has_custom_overrides]
        if overridden:
            reasons = sorted({r for s in overridden for r in s.instance.custom_override_reasons})
            reason_str = f" ({', '.join(reasons)})" if reasons else ""
            self._set_status(
                f"Blocked: cannot auto-restart detached instance(s) launched with custom CLI overrides{reason_str} "
                "— stop and relaunch manually."
            )
            return

        preview_msg = self._build_restart_preview_message(restartable)

        def _on_confirm(confirmed: bool) -> None:
            if confirmed:
                self._execute_restart(restartable)

        self.app.push_screen(
            ConfirmActionModal(
                f"Restart '{self.compartment_name}'?",
                preview_msg,
                confirm_label="Restart Now",
                confirm_variant="primary",
            ),
            _on_confirm,
        )

    def _execute_restart(self, restartable: list[InstanceSnapshot]) -> None:
        # Re-check live snapshots right before killing so already-exited instances are not
        # respawned and newly started custom-override instances cannot bypass refusal (#341).
        # Fail closed if the live check itself fails rather than relying on stale snapshots.
        target_ids = list(dict.fromkeys(s.instance.instance_id for s in restartable))
        try:
            current_snaps = self.manager_app._sampler.sample_compartment_snapshots(
                self.ctx, self.compartment_name
            )
        except Exception as e:
            self._restart_required = True
            self._restart_failed_message = (
                f"⚠ Restart aborted — failed to verify running instances ({e})."
            )
            self._update_restart_banner()
            self._set_status(
                f"Error: failed to verify running instances before restart ({e}) — restart aborted."
            )
            return

        live_by_id = {s.instance.instance_id: s for s in current_snaps}
        if current_snaps:
            current_overridden = [
                s
                for s in current_snaps
                if s.instance.detached and s.instance.command and s.instance.has_custom_overrides
            ]
            if current_overridden:
                reasons = sorted(
                    {sanitize_terminal_text(r) for s in current_overridden for r in s.instance.custom_override_reasons}
                )
                reason_str = f" ({', '.join(reasons)})" if reasons else ""
                self.refresh_all(reload_form=False)
                self._set_status(
                    f"Blocked: cannot auto-restart detached instance(s) launched with custom CLI overrides{reason_str} "
                    "— stop and relaunch manually."
                )
                return
            to_restart = [live_by_id[iid] for iid in target_ids if iid in live_by_id]
        else:
            to_restart = [s for s in restartable if s.instance.instance_id in live_by_id] if live_by_id else []

        if not to_restart:
            self.refresh_all(reload_form=False)
            self._set_status("No matching detached instances remain running to restart.")
            return

        relaunch_specs: list[tuple[list[str], bool, list[str]]] = [
            (
                list(s.instance.command),
                bool(s.instance.no_secrets),
                list(s.instance.secret_names),
            )
            for s in to_restart
        ]
        for snap in to_restart:
            try:
                kill_instance(
                    snap.instance,
                    running_dir=self.manager_app.running_dir,
                    proc_root=self.manager_app.proc_root,
                    cgroup_root=self.manager_app.cgroup_root,
                )
            except RuntimeControlError as e:
                self.refresh_all(reload_form=False)
                self._set_status(
                    f"Error: failed to stop instance {snap.instance.instance_id} before restart ({e}) — relaunch aborted."
                )
                return

        has_attached = any(not s.instance.detached for s in current_snaps)
        succeeded = 0
        failures: list[str] = []
        last_log_uri: str | None = None
        for cmd, no_secrets, secret_names in relaunch_specs:
            spawn_kwargs: dict[str, Any] = {"detach": True}
            if no_secrets:
                spawn_kwargs["no_secrets"] = True
            if secret_names:
                spawn_kwargs["secret_names"] = secret_names
            res = self.manager_app._spawn_launcher(self.compartment_name, cmd, **spawn_kwargs)
            if isinstance(res, tuple) and len(res) >= 2:
                ok = bool(res[0])
                msg = str(res[1])
                log_uri = res[2] if len(res) >= 3 else None
                if log_uri:
                    last_log_uri = log_uri
                if ok:
                    succeeded += 1
                else:
                    failures.append(msg)
            else:
                succeeded += 1

        if failures:
            detail = "; ".join(failures)
            self._restart_required = True
            self._restart_failed_message = (
                f"⚠ Restart partially failed ({succeeded}/{len(relaunch_specs)} relaunched) — check status bar."
                if succeeded
                else f"⚠ Restart failed — {detail}"
            )
            self.refresh_all(reload_form=False)
            prefix = (
                f"Restart partially failed ({succeeded}/{len(relaunch_specs)} relaunched): "
                if succeeded
                else "Error: restart failed — "
            )
            self._set_status(f"{prefix}{detail}", trusted_log_uri=last_log_uri)
            return

        self._restart_failed_message = None
        self._restart_required = has_attached
        self.refresh_all(reload_form=False)
        self._set_status(
            f"Restarted {succeeded} detached instance(s) of '{self.compartment_name}'",
            trusted_log_uri=last_log_uri,
        )
