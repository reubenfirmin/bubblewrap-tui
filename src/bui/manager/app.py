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
from textual.css.query import NoMatches
from textual.message import Message
from textual.screen import Screen
from textual.widgets import Button, DataTable, Footer, Header, Static

from bui import BUI_VERSION
from bui.core.compartments import (
    CompartmentError,
    create_compartment,
    destroy_compartment,
    list_compartments,
)
from bui.core.desktop.pipewire_media import MediaPermissions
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
from bui.manager.media_ui import format_media_cell, read_media_snapshot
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
    "Media",
    "Procs",
    "Memory",
    "Disk",
    "CPU",
    "Net",
    "Net ↓",
    "Net ↑",
    "Mode",
)
COMPACT_COLUMNS: tuple[str, ...] = (
    "",
    "Compartment",
    "Status",
    "Media",
    "Memory",
    "Disk",
    "CPU",
    "Net ↓/↑",
)


def _format_compact_rate(rate: float | None) -> str:
    """Format a byte/sec rate compactly for the combined narrow ``Net ↓/↑`` column."""
    if rate is None:
        return "…"
    r = max(0.0, float(rate))
    if r < 1024.0:
        return f"{int(r)}B"
    kib = r / 1024.0
    if kib < 1024.0:
        return f"{kib:.0f}K" if kib >= 100.0 else f"{kib:.1f}K"
    mib = kib / 1024.0
    if mib < 1024.0:
        return f"{mib:.0f}M" if mib >= 100.0 else f"{mib:.1f}M"
    gib = mib / 1024.0
    return f"{gib:.1f}G"


def _format_combined_net_cell(row: CompartmentRowData) -> str | Text:
    """Render compact combined ``↓<rx> ↑<tx>`` throughput cell for narrow mode."""
    if not (row.snapshots and row.net_rx_bytes is not None):
        return "-"
    if row.net_rx_rate is None and row.net_tx_rate is None:
        return Text("…", style="dim")
    rx_str = _format_compact_rate(row.net_rx_rate)
    tx_str = _format_compact_rate(row.net_tx_rate)
    cell = Text()
    cell.append(
        f"↓{rx_str}",
        style="#22C55E" if (row.net_rx_rate is not None and row.net_rx_rate > 0) else "dim",
    )
    cell.append(" ")
    cell.append(
        f"↑{tx_str}",
        style="#38BDF8" if (row.net_tx_rate is not None and row.net_tx_rate > 0) else "dim",
    )
    return cell

__all__ = [
    "CompartmentManagerApp",
    "CompartmentRowData",
]


class CompartmentTable(DataTable):
    """Keep row selection everywhere except the single-click media shortcut."""

    class MediaSelected(Message):
        def __init__(self, name: str) -> None:
            super().__init__()
            self.name = name

    def on_click(self, event: events.Click) -> None:
        meta = event.style.meta
        row, column = meta.get("row", -1), meta.get("column", -1)
        if (
            event.button != 1
            or meta.get("out_of_bounds")
            or not 0 <= row < self.row_count
            or not 0 <= column < len(self.columns)
            or self.ordered_columns[column].key.value != "media"
        ):
            return
        event.prevent_default()
        event.stop()
        self.move_cursor(row=row)
        name = self.ordered_rows[row].key.value
        if name is not None:
            self.post_message(self.MediaSelected(name))


class CompartmentManagerApp(App):
    """Qubes-style Host Admin TUI for inspecting and controlling bui compartments."""

    TITLE = f"bui Compartment Manager v{BUI_VERSION}"
    CSS = EDITOR_CSS + "\n" + MANAGER_CSS
    ENABLE_COMMAND_PALETTE = False

    BINDINGS = [
        Binding("q", "quit", "Quit", show=True),
        Binding("enter", "inspect_on_enter", "Inspect", show=False, priority=True),
        Binding("i", "inspect_compartment", "Inspect", show=True),
        Binding("m", "sound_camera", "Sound/Camera", show=False),
        Binding("l", "launch_app", "Launch", show=True),
        Binding("n", "new_compartment", "New", show=True),
        Binding("p", "toggle_pause", "Pause/Resume", show=True),
        Binding("w", "toggle_network_cut", "Cut/Restore Net", show=True),
        Binding("s", "stop_compartment", "Stop", show=True),
        Binding("k", "stop_compartment", "Stop", show=False),
        Binding("d", "destroy_compartment", "Destroy", show=True),
        Binding("r", "refresh", "Refresh", show=True),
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

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("", id="summary-bar")
        yield CompartmentTable(
            id="compartments-table", cursor_type="row", zebra_stripes=True,
            cursor_foreground_priority="renderable",
        )
        yield Static(
            "No compartments yet. Press 'n' to create one (or run: bui compartment create <name>).",
            id="empty-state",
            classes="hidden",
        )
        with Horizontal(id="action-bar"):
            yield Button("New", id="btn-new", variant="success")
            yield Button("Inspect", id="btn-inspect", variant="primary")
            yield Button("Launch", id="btn-launch", variant="primary")
            yield Button("Media", id="btn-media", variant="primary", tooltip="Sound and camera permissions (m)")
            yield Static("", id="action-spacer")
            yield Button("Pause", id="btn-pause", variant="warning", disabled=True)
            yield Button("Cut Net", id="btn-net-cut", variant="error", disabled=True)
            yield Button("Stop", id="btn-stop", variant="error", disabled=True)
            yield Static("│", id="action-divider")
            yield Button("Destroy", id="btn-destroy", variant="error", disabled=True)
        initial_status = (
            format_update_status_line(BUI_VERSION, self._update_available)
            if self._update_available
            else ""
        )
        yield Static(
            initial_status,
            id="status-bar",
            classes="" if initial_status else "hidden",
        )
        yield Footer()

    def _focus_table(self) -> None:
        """Keep keyboard focus on the compartment table so Enter inspects instead of re-clicking buttons."""
        if not self.screen_stack or self.screen is not self.screen_stack[0] or not self._row_order:
            return
        try:
            self.query_one("#compartments-table", DataTable).focus()
        except NoMatches:
            pass

    def _sync_compact_class(self, width: int | None = None) -> None:
        w = width if width is not None else self.size.width
        is_compact = w < COMPACT_TABLE_WIDTH
        for scr in self.screen_stack:
            scr.set_class(is_compact, "compact")

    def push_screen(self, screen, callback=None, wait_for_dismiss=False):
        if isinstance(screen, Screen):
            screen.set_class(self.size.width < COMPACT_TABLE_WIDTH, "compact")
        if wait_for_dismiss:
            return super().push_screen(screen, callback=callback, wait_for_dismiss=wait_for_dismiss)

        def _after_dismiss(result=None):
            try:
                if callback is not None:
                    return callback(result)
            finally:
                self.call_after_refresh(self._focus_table)

        return super().push_screen(screen, callback=_after_dismiss, wait_for_dismiss=wait_for_dismiss)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "inspect_on_enter":
            if not self.screen_stack or self.screen is not self.screen_stack[0] or not self._row_order:
                return False
            try:
                table = self.query_one("#compartments-table", DataTable)
            except NoMatches:
                return False
            hover_row = getattr(table, "hover_row", -1)
            if table.is_mouse_over and 0 <= hover_row < len(self._row_order):
                return True
            if self.focused is table:
                return True
            return False
        if isinstance(self.screen, CompartmentInspectorScreen):
            if action == "sound_camera":
                return False
            # Dashboard actions target the selected row behind the device controls.
            if self.screen.active_tab == "tab-media" and action != "quit":
                if any(binding.action == action for binding in self.BINDINGS):
                    return False
        return super().check_action(action, parameters)

    def action_inspect_on_enter(self) -> None:
        try:
            table = self.query_one("#compartments-table", DataTable)
        except NoMatches:
            return
        hover_row = getattr(table, "hover_row", -1)
        if table.is_mouse_over and 0 <= hover_row < len(self._row_order):
            table.move_cursor(row=hover_row)
        self.action_inspect_compartment()

    def _configure_table_columns(self, *, compact: bool) -> None:
        self._compact_table = compact
        table = self.query_one("#compartments-table", DataTable)
        table.clear(columns=True)
        for label in COMPACT_COLUMNS if compact else WIDE_COLUMNS:
            table.add_column(label, key="media" if label == "Media" else None)

    def _apply_responsive_layout(self, width: int | None = None) -> None:
        w = width if width is not None else self.size.width
        self.screen_stack[0].set_class(w < COMPACT_TABLE_WIDTH, "narrow")
        self._sync_compact_class(w)

        want_compact = w < COMPACT_TABLE_WIDTH
        if want_compact != self._compact_table:
            selected = self._get_selected_name()
            self._configure_table_columns(compact=want_compact)
            self._render_table_rows(prev_selected=selected)
        if self._rows:
            self._update_summary_bar()

    def on_mount(self) -> None:
        self._configure_table_columns(compact=(self.size.width < COMPACT_TABLE_WIDTH))
        if self.size.width < COMPACT_TABLE_WIDTH:
            self.screen.add_class("narrow")
        self._sync_compact_class()
        self.refresh_compartments(refresh_disk=True)
        self._focus_table()
        if self.refresh_interval > 0:
            self.set_interval(self.refresh_interval, self._poll_compartments_bg)
            self.set_interval(DISK_REFRESH_INTERVAL, self._poll_disk_usage_bg)

    @on(events.ScreenResume)
    def _on_screen_resume(self) -> None:
        self._sync_compact_class()
        self._focus_table()

    @on(events.Resize)
    def _on_resize(self, event: events.Resize) -> None:
        self._apply_responsive_layout(event.size.width)

    def _set_status(self, message: str) -> None:
        bar = self.query_one("#status-bar", Static)
        if not message.strip():
            bar.update("")
            bar.add_class("hidden")
            return
        bar.update(format_status_text(message))
        bar.remove_class("hidden")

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
    ) -> tuple[dict[str, CompartmentRowData], list[str]]:
        """Collect compartments, live snapshots, network cut state, and media mixer state (thread-safe)."""
        compartments = list_compartments(base_dir=self.base_dir)
        media_status, media_state, media_error = read_media_snapshot()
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
                media_unknown=media_error is not None,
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
        return rows, [c.name for c in compartments]

    def _apply_rows_data(
        self, rows: dict[str, CompartmentRowData], row_order: list[str]
    ) -> None:
        prev_selected = self._get_selected_name()
        self._rows = rows
        self._row_order = row_order
        self._render_table_rows(prev_selected=prev_selected)
        self._update_summary_bar()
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

            media_cell = format_media_cell(
                row.media_perms,
                row.media_effective,
                ready=row.media_ready,
                unknown=row.media_unknown,
                media_mode=row.media_mode,
            )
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
                    media_cell,
                    mem,
                    disk_cell,
                    cpu,
                    _format_combined_net_cell(row),
                    key=comp.name,
                )
            else:
                table.add_row(
                    _color_badge(comp.color),
                    comp.name,
                    comp.policy,
                    _status_badge(row.status),
                    media_cell,
                    procs,
                    mem,
                    disk_cell,
                    cpu,
                    net_cell,
                    net_down,
                    net_up,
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
        rows, order = self._collect_rows_data()
        self.call_from_thread(self._apply_rows_data, rows, order)

    def refresh_compartments(self, *, refresh_disk: bool = False) -> None:
        """Reload compartments and live cgroup/proc snapshots, preserving row selection."""
        sync_disk = self.refresh_interval <= 0
        rows, order = self._collect_rows_data(include_disk=sync_disk)
        if sync_disk:
            self._disk_cache = {
                name: row.disk_bytes
                for name, row in rows.items()
                if row.disk_bytes is not None
            }
        self._apply_rows_data(rows, order)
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

        w = self.size.width if self.size.width > 0 else COMPACT_TABLE_WIDTH
        avail = max(40, w - (2 if w < NARROW_DASHBOARD_WIDTH else 4))
        is_compact = w < COMPACT_TABLE_WIDTH
        sep = " | " if is_compact else "  |  "

        selected = self._get_selected_row()
        if selected is not None and selected.display_mode != "none":
            disp_mode = selected.display_mode
        else:
            disp_mode = highest_risk_display_mode([r.display_mode for r in self._rows.values()])
        disp_badge = format_display_mode_badge(disp_mode)
        if selected is not None and selected.media_mode in ("raw", "mixed"):
            m_mode = selected.media_mode
        else:
            m_mode = summarize_media_mode([r.media_mode for r in self._rows.values()])
        media_badge = format_media_mode_badge(m_mode) if m_mode in ("raw", "mixed") else None

        def _build_summary(base_text: str) -> Text:
            txt = Text(base_text, no_wrap=True, overflow="ellipsis")
            if disp_badge is not None:
                txt.append(f"{sep}Display: ")
                txt.append_text(disp_badge)
            if media_badge is not None:
                txt.append(f"{sep}Media: ")
                txt.append_text(media_badge)
            return txt

        if not is_compact:
            summary = _build_summary(
                f"Compartments: {total}{sep}Running: {running}{sep}Paused: {paused}{sep}"
                f"Processes: {procs}{sep}Memory: {format_bytes(mem)}{sep}Disk: {disk_str}"
            )
        else:
            paused_seg = f"{sep}Paused: {paused}" if paused else ""
            summary = _build_summary(
                f"Compartments: {total}{sep}Running: {running}{paused_seg}{sep}"
                f"Procs: {procs}{sep}Mem: {format_bytes(mem)}{sep}Disk: {disk_str}"
            )
            if summary.cell_len > avail:
                summary = _build_summary(
                    f"Comps: {total}{sep}Run: {running}{paused_seg}{sep}"
                    f"{format_bytes(mem)}{sep}{disk_str}"
                )
        self.query_one("#summary-bar", Static).update(summary)

    def _update_action_bar(self) -> None:
        """Synchronize dynamic labels and enabled/disabled states with the selected row."""
        row = self._get_selected_row()
        self.query_one("#btn-media", Button).disabled = row is None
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
            pause_btn.refresh(layout=True)
            net_btn.label = "Cut Net"
            net_btn.variant = "error"
            net_btn.disabled = True
            net_btn.refresh(layout=True)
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
        pause_btn.refresh(layout=True)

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
        net_btn.refresh(layout=True)

        # Stop only enabled when compartment has active instances
        stop_btn.disabled = not bool(row.snapshots)

    @on(DataTable.RowHighlighted, "#compartments-table")
    def on_row_highlighted(self, _event: DataTable.RowHighlighted) -> None:
        self._update_action_bar()

    @on(DataTable.RowSelected, "#compartments-table")
    def on_row_selected(self, _event: DataTable.RowSelected) -> None:
        self.action_inspect_compartment()

    # ------------------------------------------------------------------
    # Button handlers
    # ------------------------------------------------------------------
    @on(Button.Pressed, "#btn-inspect")
    def _on_btn_inspect(self) -> None:
        self._focus_table()
        self.action_inspect_compartment()

    @on(Button.Pressed, "#btn-new")
    def _on_btn_new(self) -> None:
        self._focus_table()
        self.action_new_compartment()

    @on(Button.Pressed, "#btn-launch")
    def _on_btn_launch(self) -> None:
        self._focus_table()
        self.action_launch_app()

    @on(Button.Pressed, "#btn-pause")
    def _on_btn_pause(self) -> None:
        self.action_toggle_pause()
        self._focus_table()

    @on(Button.Pressed, "#btn-net-cut")
    def _on_btn_net_cut(self) -> None:
        self.action_toggle_network_cut()
        self._focus_table()

    @on(Button.Pressed, "#btn-stop")
    def _on_btn_stop(self) -> None:
        self._focus_table()
        self.action_stop_compartment()

    @on(Button.Pressed, "#btn-destroy")
    def _on_btn_destroy(self) -> None:
        self._focus_table()
        self.action_destroy_compartment()

    @on(Button.Pressed, "#btn-media")
    def action_sound_camera(self) -> None:
        name = self._get_selected_name()
        if name is not None:
            self.push_screen(CompartmentInspectorScreen(name, initial_tab="tab-media"))

    @on(CompartmentTable.MediaSelected)
    def _on_media_selected(self, event: CompartmentTable.MediaSelected) -> None:
        self.push_screen(CompartmentInspectorScreen(event.name, initial_tab="tab-media"))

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
                    compact_header=result.get("compact_header", False),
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
        no_secrets: bool = False,
        secret_names: list[str] | None = None,
    ) -> None:
        """Invoke ``bui-launch`` (detached in background or suspended in foreground)."""
        _ok, msg = spawn_compartment_launcher(
            compartment,
            command,
            detach=detach,
            bind_cwd=bind_cwd,
            no_secrets=no_secrets,
            secret_names=secret_names,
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
            extra_launch: dict[str, Any] = {}
            if result.get("no_secrets"):
                extra_launch["no_secrets"] = True
            if result.get("secret_names"):
                extra_launch["secret_names"] = result["secret_names"]
            self._spawn_launcher(
                name,
                cmd,
                detach=result["detach"],
                bind_cwd=result["bind_cwd"],
                **extra_launch,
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
