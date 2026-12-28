"""Qubes-style Compartment Manager TUI (default ``bui`` dashboard)."""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any

from rich.text import Text
from textual import events, on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.widgets import Button, DataTable, Footer, Header, Static

from bui import BUI_VERSION
from bui.core.compartments import (
    CompartmentError,
    create_compartment,
    destroy_compartment,
    list_compartments,
)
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
    set_global_media_permission,
)
from bui.core.model.bound_directory import BoundDirectory
from bui.core.net import NetControlError, connect_instance_net_control
from bui.core.default_profiles import list_available_profile_names
from bui.core.fileutils import dir_usage
from bui.core.profiles import BUI_PROFILES_DIR
from bui.core.update_check import format_update_status_line
from bui.core.runtime import (
    CpuRateTracker,
    InstanceSnapshot,
    NetRateTracker,
    RuntimeControlError,
    format_byte_rate,
    format_bytes,
    format_cpu_percent,
    inspect_all_running,
    kill_instance,
    pause_instance,
    resume_instance,
)
from bui.manager.inspector import CompartmentInspectorScreen
from bui.manager.media_ui import (
    MEDIA_LABELS,
    SETUP_CONFIRM_BODY,
    SETUP_CONFIRM_TITLE,
    can_offer_wireplumber_setup,
    format_media_button,
    format_media_cell,
)
from bui.manager.modals import (
    ConfirmActionModal,
    LaunchCommandModal,
    NewCompartmentModal,
)
from bui.manager.models import (
    CompartmentRowData,
    color_badge as _color_badge,
    format_status_text,
    spawn_compartment_launcher,
    status_badge as _status_badge,
)

from bui.tui.app import APP_CSS as EDITOR_CSS

MANAGER_CSS = (Path(__file__).parent / "styles.css").read_text(encoding="utf-8")

# Responsive breakpoints (#17)
COMPACT_TABLE_WIDTH = 105
NARROW_DASHBOARD_WIDTH = 90
DISK_REFRESH_INTERVAL = 30.0

WIDE_COLUMNS: tuple[str, ...] = (
    "",
    "Compartment",
    "Policy",
    "Status",
    "Procs",
    "Memory",
    "Disk",
    "CPU",
    "Net",
    "Net ↓",
    "Net ↑",
    "Media",
    "Mode",
)
COMPACT_COLUMNS: tuple[str, ...] = (
    "",
    "Compartment",
    "Status",
    "Memory",
    "Disk",
    "CPU",
    "Net ↓",
    "Net ↑",
)

__all__ = [
    "CompartmentManagerApp",
    "CompartmentRowData",
]


class CompartmentManagerApp(App):
    """Qubes-style Host Admin TUI for inspecting and controlling bui compartments."""

    TITLE = f"bui Compartment Manager v{BUI_VERSION}"
    CSS = EDITOR_CSS + "\n" + MANAGER_CSS
    ENABLE_COMMAND_PALETTE = False

    BINDINGS = [
        Binding("i", "inspect_compartment", "Inspect", show=True),
        Binding("l", "launch_app", "Launch", show=True),
        Binding("n", "new_compartment", "New", show=True),
        Binding("p", "toggle_pause", "Pause/Resume", show=True),
        Binding("w", "toggle_network_cut", "Cut/Restore Net", show=True),
        Binding("s", "stop_compartment", "Stop", show=True),
        Binding("k", "stop_compartment", "Stop", show=False),
        Binding("d", "destroy_compartment", "Destroy", show=True),
        Binding("r", "refresh", "Refresh", show=True),
        Binding("q", "quit", "Quit", show=True),
    ]

    def __init__(
        self,
        *,
        base_dir: Path | None = None,
        running_dir: Path | None = None,
        proc_root: Path = Path("/proc"),
        cgroup_root: Path = Path("/sys/fs/cgroup"),
        profiles_dir: Path | None = None,
        applications_dir: Path | None = None,
        bin_dir: Path | None = None,
        icons_dir: Path | None = None,
        host_desktop_dirs: list[Path] | tuple[Path, ...] | None = None,
        refresh_interval: float = 2.0,
        update_available: str | None = None,
    ) -> None:
        super().__init__()
        self.base_dir = base_dir
        self.running_dir = running_dir
        self.proc_root = proc_root
        self.cgroup_root = cgroup_root
        self.profiles_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
        self.applications_dir = applications_dir
        self.bin_dir = bin_dir
        self.icons_dir = icons_dir
        self.host_desktop_dirs = host_desktop_dirs
        self.refresh_interval = refresh_interval
        self._update_available = update_available

        self._rows: dict[str, CompartmentRowData] = {}
        self._row_order: list[str] = []
        self._disk_cache: dict[str, int] = {}
        self._cpu_tracker = CpuRateTracker()
        self._net_tracker = NetRateTracker()
        self._compact_table: bool = False
        self._media_status: MediaPolicyStatus = MediaPolicyStatus()
        self._media_state: MediaState | None = MediaState()
        self._media_read_error: str | None = None

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("", id="summary-bar")
        with Horizontal(id="media-mixer-bar"):
            yield Static("Global Media:", id="media-global-label", classes="media-label")
            yield Button("🔊 Setup", id="btn-global-speaker", classes="media-btn")
            yield Button("📷 Setup", id="btn-global-camera", classes="media-btn")
            yield Button("🎤 Setup", id="btn-global-mic", classes="media-btn")
            yield Static("│", id="media-divider")
            yield Static("Compartment:", id="media-comp-label", classes="media-label")
            yield Button("🔊 Setup", id="btn-comp-speaker", classes="media-btn", disabled=True)
            yield Button("📷 Setup", id="btn-comp-camera", classes="media-btn", disabled=True)
            yield Button("🎤 Setup", id="btn-comp-mic", classes="media-btn", disabled=True)
        yield DataTable(id="compartments-table", cursor_type="row", zebra_stripes=True)
        yield Static(
            "No compartments yet. Press 'n' to create one (or run: bui compartment create <name>).",
            id="empty-state",
            classes="hidden",
        )
        with Horizontal(id="action-bar"):
            yield Button("Inspect", id="btn-inspect", variant="primary")
            yield Button("Launch", id="btn-launch", variant="primary")
            yield Button("New", id="btn-new", variant="success")
            yield Static("", id="action-spacer")
            yield Button("Pause", id="btn-pause", variant="warning", disabled=True)
            yield Button("Cut Net", id="btn-net-cut", variant="error", disabled=True)
            yield Button("Stop", id="btn-stop", variant="error", disabled=True)
            yield Static("│", id="action-divider")
            yield Button("Destroy", id="btn-destroy", variant="error", disabled=True)
        initial_status = (
            format_update_status_line(BUI_VERSION, self._update_available)
            if self._update_available
            else "Ready"
        )
        yield Static(initial_status, id="status-bar")
        yield Footer()

    def _configure_table_columns(self, *, compact: bool) -> None:
        self._compact_table = compact
        table = self.query_one("#compartments-table", DataTable)
        table.clear(columns=True)
        table.add_columns(*(COMPACT_COLUMNS if compact else WIDE_COLUMNS))

    def _apply_responsive_layout(self, width: int | None = None) -> None:
        w = width if width is not None else self.size.width
        if w < NARROW_DASHBOARD_WIDTH:
            self.screen.add_class("narrow")
        else:
            self.screen.remove_class("narrow")

        want_compact = w < COMPACT_TABLE_WIDTH
        if want_compact != self._compact_table:
            self._configure_table_columns(compact=want_compact)
            self._render_table_rows()

    def on_mount(self) -> None:
        self._configure_table_columns(compact=(self.size.width < COMPACT_TABLE_WIDTH))
        if self.size.width < NARROW_DASHBOARD_WIDTH:
            self.screen.add_class("narrow")
        self.refresh_compartments(refresh_disk=True)
        if self.refresh_interval > 0:
            self.set_interval(self.refresh_interval, self._poll_compartments_bg)
            self.set_interval(DISK_REFRESH_INTERVAL, self._poll_disk_usage_bg)

    @on(events.Resize)
    def _on_resize(self, event: events.Resize) -> None:
        self._apply_responsive_layout(event.size.width)

    def _set_status(self, message: str) -> None:
        self.query_one("#status-bar", Static).update(format_status_text(message))

    def _get_selected_name(self) -> str | None:
        if not self._row_order:
            return None
        table = self.query_one("#compartments-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self._row_order):
            return self._row_order[0]
        return self._row_order[idx]

    def _get_selected_row(self) -> CompartmentRowData | None:
        name = self._get_selected_name()
        return self._rows.get(name) if name else None

    def _collect_disk_usage(self) -> dict[str, int]:
        """Compute persistent home directory byte usage per compartment (thread-safe)."""
        usage: dict[str, int] = {}
        for comp in list_compartments(base_dir=self.base_dir):
            if comp.disposable:
                continue
            total_bytes, _file_count = dir_usage(comp.get_home_dir(self.base_dir))
            usage[comp.name] = total_bytes
        return usage

    @work(thread=True, exclusive=True, group="dashboard-disk")
    def _poll_disk_usage_bg(self) -> None:
        """Background worker computing persistent home disk usage off the UI loop."""
        usage = self._collect_disk_usage()
        self.call_from_thread(self._apply_disk_usage, usage)

    def _apply_disk_usage(self, usage: dict[str, int]) -> None:
        if not self.is_mounted:
            return
        self._disk_cache = usage
        for name, row in self._rows.items():
            row.disk_bytes = None if row.compartment.disposable else usage.get(name)
        self._render_table_rows()
        self._update_summary_bar()

    def _collect_rows_data(
        self,
        *,
        include_disk: bool = False,
    ) -> tuple[dict[str, CompartmentRowData], list[str], MediaPolicyStatus, MediaState | None, str | None]:
        """Collect compartments, live snapshots, network cut state, and media mixer state (thread-safe)."""
        compartments = list_compartments(base_dir=self.base_dir)
        media_status = check_media_policy_status()
        media_state: MediaState | None = MediaState()
        media_read_error: str | None = media_status.read_error
        if media_status.policy_active:
            try:
                media_state = read_media_state(raise_on_error=True)
            except MediaReadError as e:
                media_state = None
                media_read_error = str(e)
        elif media_read_error:
            media_state = None
        snapshots = inspect_all_running(
            prune_stale=True,
            running_dir=self.running_dir,
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
        )
        self._cpu_tracker.apply_to_snapshots(snapshots)
        self._net_tracker.apply_to_snapshots(snapshots)

        by_comp: dict[str, list[InstanceSnapshot]] = {}
        for snap in snapshots:
            key = snap.instance.compartment
            if key:
                by_comp.setdefault(key, []).append(snap)

        disk_cache = dict(self._disk_cache)
        if include_disk:
            disk_cache = {
                c.name: dir_usage(c.get_home_dir(self.base_dir))[0]
                for c in compartments
                if not c.disposable
            }

        rows: dict[str, CompartmentRowData] = {}
        for c in compartments:
            snaps = by_comp.get(c.name, [])
            online_snaps = [
                s for s in snaps if getattr(s.instance, "network_mode", "filter") != "offline"
            ]
            net_cut_count = 0
            net_partial_count = 0
            net_policy_unresolved = False
            has_net_ctrl = False
            from bui.core.net.control import is_status_partially_cut

            for snap in online_snaps:
                if snap.instance.net_control_socket:
                    try:
                        client = connect_instance_net_control(snap.instance)
                        client.timeout = 0.25 if snap.status == "paused" else 0.35
                        st = client.status()
                        has_net_ctrl = True
                        if st.get("cut"):
                            net_cut_count += 1
                        elif is_status_partially_cut(st):
                            net_partial_count += 1
                        if st.get("policy_unresolved"):
                            net_policy_unresolved = True
                    except NetControlError:
                        pass
            net_total = len(online_snaps)
            net_cut = net_total > 0 and net_cut_count == net_total
            rows[c.name] = CompartmentRowData(
                compartment=c,
                snapshots=snaps,
                net_cut=net_cut,
                net_cut_count=net_cut_count,
                net_partial_count=net_partial_count,
                net_total_count=net_total,
                net_policy_unresolved=net_policy_unresolved,
                has_net_control=has_net_ctrl,
                disk_bytes=None if c.disposable else disk_cache.get(c.name),
                media_ready=media_status.ready,
                media_unknown=media_state is None,
                media_perms=(
                    media_state.compartment_perms(c.media_id)
                    if media_state is not None
                    else MediaPermissions()
                ),
                media_effective=(
                    media_state.effective(c.media_id)
                    if media_state is not None
                    else MediaPermissions()
                ),
            )
        return rows, [c.name for c in compartments], media_status, media_state, media_read_error

    def _apply_rows_data(
        self,
        rows: dict[str, CompartmentRowData],
        row_order: list[str],
        media_status: MediaPolicyStatus | None = None,
        media_state: MediaState | None = None,
        media_read_error: str | None = None,
        *,
        update_media_state: bool = False,
    ) -> None:
        prev_selected = self._get_selected_name()
        self._rows = rows
        self._row_order = row_order
        if media_status is not None:
            self._media_status = media_status
        if update_media_state or media_state is not None:
            self._media_state = media_state
            self._media_read_error = media_read_error
        self._render_table_rows(prev_selected=prev_selected)
        self._update_summary_bar()
        self._update_media_bar()
        self._update_action_bar()

    def _render_table_rows(self, *, prev_selected: str | None = None) -> None:
        if prev_selected is None:
            prev_selected = self._get_selected_name()

        table = self.query_one("#compartments-table", DataTable)
        empty = self.query_one("#empty-state", Static)

        table.clear(columns=False)
        if not self._row_order:
            table.add_class("hidden")
            empty.remove_class("hidden")
            return

        empty.add_class("hidden")
        table.remove_class("hidden")
        for name in self._row_order:
            row = self._rows[name]
            comp = row.compartment
            mode = "disposable" if comp.disposable else "persistent"
            mem = format_bytes(row.memory_bytes) if row.snapshots else "-"
            cpu = format_cpu_percent(row.cpu_percent, pending="…") if row.snapshots else "-"
            procs = str(row.process_count) if row.snapshots else "-"
            if row.net_cut:
                net_cell: str | Text = Text("⛔ CUT", style="bold #EF4444")
            elif row.net_partial_cut:
                affected = row.net_cut_count + row.net_partial_count
                net_cell = Text(
                    f"⚠ PARTIAL CUT ({affected}/{row.net_total_count})",
                    style="bold #F59E0B",
                )
            elif row.net_policy_unresolved:
                net_cell = Text("⚠ UNRESOLVED", style="bold #F59E0B")
            else:
                net_cell = row.network_mode
            if row.snapshots and row.net_rx_bytes is not None:
                rx_str = format_byte_rate(row.net_rx_rate, pending="…")
                tx_str = format_byte_rate(row.net_tx_rate, pending="…")
                net_down: str | Text = (
                    Text(rx_str, style="#22C55E")
                    if (row.net_rx_rate is not None and row.net_rx_rate > 0)
                    else Text(rx_str, style="dim")
                )
                net_up: str | Text = (
                    Text(tx_str, style="#38BDF8")
                    if (row.net_tx_rate is not None and row.net_tx_rate > 0)
                    else Text(tx_str, style="dim")
                )
            else:
                net_down = "-"
                net_up = "-"

            if comp.disposable:
                disk_cell: str | Text = Text("tmpfs", style="dim")
            elif row.disk_bytes is not None:
                disk_cell = format_bytes(row.disk_bytes)
            else:
                disk_cell = Text("…", style="dim")

            if self._compact_table:
                if row.net_cut:
                    status_cell: str | Text = Text("⛔ CUT", style="bold #EF4444")
                elif row.net_partial_cut:
                    affected = row.net_cut_count + row.net_partial_count
                    status_cell = Text(
                        f"⚠ PARTIAL ({affected}/{row.net_total_count})",
                        style="bold #F59E0B",
                    )
                elif row.net_policy_unresolved:
                    status_cell = Text("⚠ UNRESOLVED", style="bold #F59E0B")
                else:
                    status_cell = _status_badge(row.status)
                table.add_row(
                    _color_badge(comp.color),
                    comp.name,
                    status_cell,
                    mem,
                    disk_cell,
                    cpu,
                    net_down,
                    net_up,
                    key=comp.name,
                )
            else:
                table.add_row(
                    _color_badge(comp.color),
                    comp.name,
                    comp.policy,
                    _status_badge(row.status),
                    procs,
                    mem,
                    disk_cell,
                    cpu,
                    net_cell,
                    net_down,
                    net_up,
                    format_media_cell(
                        row.media_perms,
                        row.media_effective,
                        ready=row.media_ready,
                        unknown=row.media_unknown,
                        media_mode=row.media_mode,
                    ),
                    mode,
                    key=comp.name,
                )

        target_idx = 0
        if prev_selected and prev_selected in self._row_order:
            target_idx = self._row_order.index(prev_selected)
        table.move_cursor(row=target_idx)

    @work(thread=True, exclusive=True, group="dashboard-poll")
    def _poll_compartments_bg(self) -> None:
        """Background worker polling compartments + sockets off the Textual event loop."""
        rows, order, media_status, media_state, media_read_error = self._collect_rows_data()
        self.call_from_thread(
            self._apply_rows_data,
            rows,
            order,
            media_status,
            media_state,
            media_read_error,
            update_media_state=True,
        )

    def refresh_compartments(self, *, refresh_disk: bool = False) -> None:
        """Reload compartments and live cgroup/proc snapshots, preserving row selection."""
        sync_disk = self.refresh_interval <= 0
        rows, order, media_status, media_state, media_read_error = self._collect_rows_data(
            include_disk=sync_disk
        )
        if sync_disk:
            self._disk_cache = {
                name: row.disk_bytes
                for name, row in rows.items()
                if row.disk_bytes is not None
            }
        self._apply_rows_data(
            rows,
            order,
            media_status,
            media_state,
            media_read_error,
            update_media_state=True,
        )
        if refresh_disk and self.refresh_interval > 0:
            self._poll_disk_usage_bg()

    def _update_summary_bar(self) -> None:
        total = len(self._rows)
        running = sum(1 for r in self._rows.values() if r.status == "running")
        paused = sum(1 for r in self._rows.values() if r.status == "paused")
        procs = sum(r.process_count for r in self._rows.values())
        mem = sum(r.memory_bytes for r in self._rows.values())
        persistent = [r for r in self._rows.values() if not r.compartment.disposable]
        if persistent and any(r.disk_bytes is None for r in persistent):
            disk_str = "…"
        else:
            disk_str = format_bytes(sum(r.disk_bytes or 0 for r in persistent))
        from bui.manager.models import (
            format_display_mode_badge,
            format_media_mode_badge,
            highest_risk_display_mode,
            summarize_media_mode,
        )

        summary = Text(
            f"Compartments: {total}   |   Running: {running}   |   Paused: {paused}   |   "
            f"Processes: {procs}   |   Memory: {format_bytes(mem)}   |   Disk: {disk_str}"
        )
        selected = self._get_selected_row()
        if selected is not None and selected.display_mode != "none":
            disp_mode = selected.display_mode
        else:
            disp_mode = highest_risk_display_mode([r.display_mode for r in self._rows.values()])
        disp_badge = format_display_mode_badge(disp_mode)
        if disp_badge is not None:
            summary.append("   |   Display: ")
            summary.append_text(disp_badge)
        if selected is not None and selected.media_mode in ("raw", "mixed"):
            m_mode = selected.media_mode
        else:
            m_mode = summarize_media_mode([r.media_mode for r in self._rows.values()])
        if m_mode in ("raw", "mixed"):
            media_badge = format_media_mode_badge(m_mode)
            if media_badge is not None:
                summary.append("   |   Media: ")
                summary.append_text(media_badge)
        self.query_one("#summary-bar", Static).update(summary)

    def _update_action_bar(self) -> None:
        """Synchronize dynamic labels and enabled/disabled states with the selected row."""
        row = self._get_selected_row()
        inspect_btn = self.query_one("#btn-inspect", Button)
        launch_btn = self.query_one("#btn-launch", Button)
        pause_btn = self.query_one("#btn-pause", Button)
        net_btn = self.query_one("#btn-net-cut", Button)
        stop_btn = self.query_one("#btn-stop", Button)
        destroy_btn = self.query_one("#btn-destroy", Button)

        if row is None:
            inspect_btn.disabled = True
            launch_btn.disabled = True
            pause_btn.label = "Pause"
            pause_btn.variant = "warning"
            pause_btn.disabled = True
            net_btn.label = "Cut Net"
            net_btn.variant = "error"
            net_btn.disabled = True
            stop_btn.disabled = True
            destroy_btn.disabled = True
            return

        inspect_btn.disabled = False
        launch_btn.disabled = False
        destroy_btn.disabled = False

        # Dynamic Pause / Resume state
        if row.status == "paused":
            pause_btn.label = "Resume"
            pause_btn.variant = "success"
            pause_btn.disabled = False
        elif row.status == "running":
            pause_btn.label = "Pause"
            pause_btn.variant = "warning"
            pause_btn.disabled = False
        else:
            pause_btn.label = "Pause"
            pause_btn.variant = "warning"
            pause_btn.disabled = True

        # Dynamic Cut Net / Restore Net state
        if row.has_net_control:
            net_btn.disabled = False
            if row.net_cut:
                net_btn.label = "Restore Net"
                net_btn.variant = "success"
            else:
                net_btn.label = "Cut Net"
                net_btn.variant = "error"
        else:
            net_btn.label = "Cut Net"
            net_btn.variant = "error"
            net_btn.disabled = True

        # Stop only enabled when compartment has active instances
        stop_btn.disabled = not bool(row.snapshots)

    def _update_media_bar(self) -> None:
        """Synchronize global master and selected-compartment PipeWire media buttons."""
        ready = self._media_status.ready
        unknown = self._media_state is None
        g_perms = self._media_state.global_perms if self._media_state is not None else MediaPermissions()
        for mclass in MEDIA_CLASSES:
            btn = self.query_one(f"#btn-global-{mclass}", Button)
            label, variant = format_media_button(
                mclass,
                ready=ready,
                enabled=g_perms.get(mclass),
                unknown=unknown,
            )
            btn.label = label
            btn.variant = variant  # type: ignore[assignment]

        row = self._get_selected_row()
        comp_label = self.query_one("#media-comp-label", Static)
        if row is None:
            comp_label.update("Compartment:")
            for mclass in MEDIA_CLASSES:
                btn = self.query_one(f"#btn-comp-{mclass}", Button)
                label, variant = format_media_button(
                    mclass, ready=ready, enabled=False, unknown=unknown
                )
                btn.label = label
                btn.variant = variant  # type: ignore[assignment]
                btn.disabled = True
            return

        comp_label.update(f"{row.compartment.name}:")
        c_perms = (
            self._media_state.compartment_perms(row.compartment.media_id)
            if self._media_state is not None
            else MediaPermissions()
        )
        c_eff = (
            self._media_state.effective(row.compartment.media_id)
            if self._media_state is not None
            else MediaPermissions()
        )
        for mclass in MEDIA_CLASSES:
            btn = self.query_one(f"#btn-comp-{mclass}", Button)
            label, variant = format_media_button(
                mclass,
                ready=ready,
                enabled=c_perms.get(mclass),
                effective=c_eff.get(mclass),
                unknown=unknown,
            )
            btn.label = label
            btn.variant = variant  # type: ignore[assignment]
            btn.disabled = False

    def _toggle_global_media(self, media_class: str) -> None:
        """Toggle a global master media class live (explicit scope, #209)."""
        self._apply_media_toggle(
            media_class,
            is_global=True,
            target_label="Global",
            media_id=None,
        )

    def _toggle_compartment_media(self, row: CompartmentRowData, media_class: str) -> None:
        """Toggle a compartment media class by unique ``media_id`` (safe if named ``'global'``)."""
        self._apply_media_toggle(
            media_class,
            is_global=False,
            target_label=row.compartment.name,
            media_id=row.compartment.media_id,
        )

    def _apply_media_toggle(
        self,
        media_class: str,
        *,
        is_global: bool,
        target_label: str,
        media_id: str | None,
    ) -> None:
        if not self._media_status.ready:
            if not can_offer_wireplumber_setup(self._media_status):
                self._set_status(f"PipeWire media unavailable: {self._media_status.reason}")
                return

            def _on_setup_confirm(confirmed: bool) -> None:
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
                    self._update_media_bar()
                    return
                try:
                    if is_global:
                        self._media_state = set_global_media_permission(media_class, True)
                    else:
                        assert media_id is not None
                        self._media_state = set_compartment_media_permission(
                            media_id, media_class, True
                        )
                    self._media_read_error = None
                except PipeWireMediaError as e:
                    self._set_status(f"Media policy installed, toggle failed: {e}")
                    self.refresh_compartments()
                    return
                self.refresh_compartments()
                self._set_status(
                    f"WirePlumber media policy activated — {target_label} {MEDIA_LABELS[media_class]}: ON"
                )

            self.push_screen(
                ConfirmActionModal(
                    SETUP_CONFIRM_TITLE,
                    SETUP_CONFIRM_BODY,
                    confirm_label="Install & Reload",
                    confirm_variant="primary",
                ),
                _on_setup_confirm,
            )
            return

        if self._media_state is None:
            self._set_status(
                f"Cannot toggle {MEDIA_LABELS[media_class]}: live media state unknown "
                f"({self._media_read_error or 'read failed'})"
            )
            return

        if is_global:
            current = self._media_state.global_perms.get(media_class)
        else:
            assert media_id is not None
            current = self._media_state.compartment_perms(media_id).get(media_class)
        new_val = not current
        try:
            if is_global:
                self._media_state = set_global_media_permission(media_class, new_val)
            else:
                assert media_id is not None
                self._media_state = set_compartment_media_permission(
                    media_id, media_class, new_val
                )
            self._media_read_error = None
        except PipeWireMediaError as e:
            self._set_status(f"Error: {e}")
            return
        self.refresh_compartments()
        label = "ON" if new_val else "OFF"
        if is_global:
            self._set_status(f"Global {MEDIA_LABELS[media_class]}: {label}")
        else:
            assert media_id is not None
            eff = self._media_state.effective(media_id).get(media_class)
            note = (
                f" (muted while Global {MEDIA_LABELS[media_class]} is OFF)"
                if (new_val and not eff)
                else ""
            )
            self._set_status(f"'{target_label}' {MEDIA_LABELS[media_class]}: {label}{note}")

    @on(DataTable.RowHighlighted, "#compartments-table")
    def on_row_highlighted(self, _event: DataTable.RowHighlighted) -> None:
        self._update_media_bar()
        self._update_action_bar()

    @on(DataTable.RowSelected, "#compartments-table")
    def on_row_selected(self, _event: DataTable.RowSelected) -> None:
        self.action_inspect_compartment()

    # ------------------------------------------------------------------
    # Button handlers
    # ------------------------------------------------------------------
    @on(Button.Pressed, "#btn-inspect")
    def _on_btn_inspect(self) -> None:
        self.action_inspect_compartment()

    @on(Button.Pressed, "#btn-new")
    def _on_btn_new(self) -> None:
        self.action_new_compartment()

    @on(Button.Pressed, "#btn-launch")
    def _on_btn_launch(self) -> None:
        self.action_launch_app()

    @on(Button.Pressed, "#btn-pause")
    def _on_btn_pause(self) -> None:
        self.action_toggle_pause()

    @on(Button.Pressed, "#btn-net-cut")
    def _on_btn_net_cut(self) -> None:
        self.action_toggle_network_cut()

    @on(Button.Pressed, "#btn-stop")
    def _on_btn_stop(self) -> None:
        self.action_stop_compartment()

    @on(Button.Pressed, "#btn-destroy")
    def _on_btn_destroy(self) -> None:
        self.action_destroy_compartment()

    @on(Button.Pressed, "#btn-global-speaker")
    def _on_btn_global_speaker(self) -> None:
        self._toggle_global_media("speaker")

    @on(Button.Pressed, "#btn-global-camera")
    def _on_btn_global_camera(self) -> None:
        self._toggle_global_media("camera")

    @on(Button.Pressed, "#btn-global-mic")
    def _on_btn_global_mic(self) -> None:
        self._toggle_global_media("mic")

    @on(Button.Pressed, "#btn-comp-speaker")
    def _on_btn_comp_speaker(self) -> None:
        row = self._get_selected_row()
        if row is not None:
            self._toggle_compartment_media(row, "speaker")

    @on(Button.Pressed, "#btn-comp-camera")
    def _on_btn_comp_camera(self) -> None:
        row = self._get_selected_row()
        if row is not None:
            self._toggle_compartment_media(row, "camera")

    @on(Button.Pressed, "#btn-comp-mic")
    def _on_btn_comp_mic(self) -> None:
        row = self._get_selected_row()
        if row is not None:
            self._toggle_compartment_media(row, "mic")

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def action_inspect_compartment(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        self.push_screen(CompartmentInspectorScreen(row.compartment.name))

    def action_refresh(self) -> None:
        self.refresh_compartments(refresh_disk=True)
        self._set_status("Refreshed")

    def action_new_compartment(self) -> None:
        available = list_available_profile_names(self.profiles_dir)

        def _handle_result(result: dict[str, Any] | None) -> None:
            if not result:
                return
            try:
                bound_dirs = [
                    BoundDirectory(path=p, readonly=ro) for p, ro in result.get("bound_dirs", [])
                ]
                comp = create_compartment(
                    result["name"],
                    policy=result["policy"],
                    color=result["color"],
                    disposable=result["disposable"],
                    bound_dirs=bound_dirs,
                    description=result["description"],
                    base_dir=self.base_dir,
                )
                self.refresh_compartments(refresh_disk=True)
                self._set_status(f"Created compartment '{comp.name}'")
            except CompartmentError as e:
                self._set_status(f"Error: {e}")

        self.push_screen(NewCompartmentModal(available), _handle_result)

    def action_toggle_pause(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        if not row.snapshots:
            self._set_status(f"'{row.compartment.name}' is not running")
            return

        name = row.compartment.name
        try:
            if row.status == "paused":
                for snap in row.snapshots:
                    resume_instance(
                        snap.instance,
                        running_dir=self.running_dir,
                        proc_root=self.proc_root,
                        cgroup_root=self.cgroup_root,
                    )
                self._set_status(f"Resumed '{name}'")
            else:
                for snap in row.snapshots:
                    pause_instance(
                        snap.instance,
                        running_dir=self.running_dir,
                        proc_root=self.proc_root,
                        cgroup_root=self.cgroup_root,
                    )
                self._set_status(f"Paused '{name}'")
        except RuntimeControlError as e:
            self._set_status(f"Error: {e}")
        self.refresh_compartments()

    def action_toggle_network_cut(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        online_snaps = [
            s for s in row.snapshots if getattr(s.instance, "network_mode", "filter") != "offline"
        ]
        controllable = [s for s in online_snaps if s.instance.net_control_socket]
        unmanaged = len(online_snaps) - len(controllable)
        if not controllable:
            self._set_status(
                f"No live network controller for '{row.compartment.name}' (requires running pasta filter)"
            )
            return

        name = row.compartment.name
        # On partial cut (row.net_cut is False), target_cut=True cuts all remaining online instances (#192).
        target_cut = not row.net_cut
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

        self.refresh_compartments()
        total = len(online_snaps)
        verb = "Cut" if target_cut else "Restored"
        if applied == 0:
            self._set_status(f"Error: {last_err or 'Failed to toggle network'}")
        elif applied == total and failed == 0 and unmanaged == 0:
            self._set_status(f"{verb} network for '{name}' (all {total} running instance(s))")
        else:
            details: list[str] = []
            if unmanaged:
                details.append(f"{unmanaged} unmanaged")
            if failed:
                details.append(f"{failed} failed")
            detail_str = ", ".join(details)
            self._set_status(
                f"Partial: {verb.lower()} {applied}/{total} running instance(s) in '{name}' ({detail_str})"
            )

    def action_stop_compartment(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        if not row.snapshots:
            self._set_status(f"'{row.compartment.name}' is not running")
            return

        name = row.compartment.name
        snapshots = list(row.snapshots)

        def _on_confirm(confirmed: bool) -> None:
            if not confirmed:
                return
            stopped = 0
            failures: list[str] = []
            for snap in snapshots:
                try:
                    kill_instance(
                        snap.instance,
                        running_dir=self.running_dir,
                        proc_root=self.proc_root,
                        cgroup_root=self.cgroup_root,
                    )
                    stopped += 1
                except (RuntimeControlError, OSError) as e:
                    failures.append(f"{snap.instance.instance_id}: {e}")
            self.refresh_compartments()
            if failures:
                self._set_status(
                    f"Error stopping '{name}' ({stopped}/{len(snapshots)} stopped): {failures[0]}"
                )
            else:
                self._set_status(f"Stopped '{name}' ({len(snapshots)} instance(s))")

        self.push_screen(
            ConfirmActionModal(
                f"Stop '{name}'?",
                f"Stop all {row.process_count} process(es) across {len(snapshots)} running instance(s)?",
                confirm_label="Stop",
                confirm_variant="error",
            ),
            _on_confirm,
        )

    def action_destroy_compartment(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        name = row.compartment.name
        snapshots = list(row.snapshots)

        def _on_confirm(confirmed: bool) -> None:
            if not confirmed:
                return
            for snap in snapshots:
                try:
                    kill_instance(
                        snap.instance,
                        running_dir=self.running_dir,
                        proc_root=self.proc_root,
                        cgroup_root=self.cgroup_root,
                    )
                except (RuntimeControlError, OSError) as e:
                    self.refresh_compartments()
                    self._set_status(
                        f"Refused to destroy '{name}': failed to stop {snap.instance.instance_id}: {e}"
                    )
                    return
            try:
                destroy_compartment(
                    name,
                    base_dir=self.base_dir,
                    bin_dir=self.bin_dir,
                    applications_dir=self.applications_dir,
                    icons_dir=self.icons_dir,
                    running_dir=self.running_dir,
                )
                self.refresh_compartments(refresh_disk=True)
                self._set_status(f"Destroyed compartment '{name}'")
            except CompartmentError as e:
                self._set_status(f"Error: {e}")

        extra = (
            f" It currently has {len(snapshots)} running instance(s) which will be killed first."
            if snapshots
            else ""
        )
        self.push_screen(
            ConfirmActionModal(
                f"Destroy '{name}'?",
                f"Permanently delete compartment '{name}', its home directory, and all tracked "
                f".desktop launchers and CLI shims.{extra}",
                confirm_label="Destroy",
                confirm_variant="error",
            ),
            _on_confirm,
        )

    def _spawn_launcher(
        self,
        compartment: str,
        command: list[str],
        *,
        detach: bool,
        bind_cwd: bool = False,
    ) -> None:
        """Invoke ``bui-launch`` (detached in background or suspended in foreground)."""
        _ok, msg = spawn_compartment_launcher(
            compartment,
            command,
            detach=detach,
            bind_cwd=bind_cwd,
            suspend_ctx=None if detach else self.suspend(),
        )
        self.refresh_compartments()
        self._set_status(msg)

    def action_launch_app(self) -> None:
        row = self._get_selected_row()
        if row is None:
            self._set_status("No compartment selected")
            return
        name = row.compartment.name

        def _handle_result(result: dict[str, Any] | None) -> None:
            if not result:
                return
            try:
                cmd = shlex.split(result["command"])
            except ValueError as e:
                self._set_status(f"Invalid command: {e}")
                return
            if not cmd:
                return
            self._spawn_launcher(
                name,
                cmd,
                detach=result["detach"],
                bind_cwd=result["bind_cwd"],
            )

        self.push_screen(
            LaunchCommandModal(
                name,
                compartment=row.compartment,
                base_dir=self.base_dir,
                applications_dir=self.applications_dir,
                bin_dir=self.bin_dir,
                host_desktop_dirs=self.host_desktop_dirs,
            ),
            _handle_result,
        )
