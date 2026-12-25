"""Compartment Inspector screen and modals for bui-manager (T11, T13).

Provides five tabs for a selected compartment:
1. Processes — live host + inner NSpid process tree with per-PID kill
2. Network — live DNS query stream, one-click allow/block domain, kill switch
3. Apps & Launchers — managed .desktop entries & CLI shims + searchable host app picker
4. Storage & Mounts — persistent $HOME disk usage, RO/RW mount editor, reset home
5. Policy — compartment policy/override editor + embedded bui.tui profile editor
   with "Restart required" detection for running compartments
"""

from __future__ import annotations

import os
import signal
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    Select,
    Static,
    TabbedContent,
    TabPane,
)

from bui.core.compartments import (
    COMPARTMENT_COLORS,
    Compartment,
    CompartmentError,
    load_compartment,
    reset_compartment,
    save_compartment,
)
from bui.core.desktop import (
    COLOR_HEX,
    DesktopEntryError,
    DesktopEntryInfo,
    ShimError,
    add_desktop_entry,
    add_shim,
    discover_host_desktop_entries,
    list_managed_desktop_entries,
    list_shims,
    remove_desktop_entry,
    remove_shim,
)
from bui.core.model.bound_directory import BoundDirectory
from bui.core.net import NetControlError, connect_instance_net_control
from bui.core.profiles import Profile, ProfileError, ProfileValidationError
from bui.core.runtime import (
    InstanceSnapshot,
    ProcessInfo,
    RuntimeControlError,
    format_bytes,
    format_cpu_usec,
    inspect_all_running,
    kill_instance,
    kill_pid_in_instance,
)
from bui.manager.modals import ConfirmActionModal
from bui.tui.controller.sync import ConfigSyncManager
from bui.tui.ui.tabs.sandbox import compose_sandbox_tab
from bui.tui.ui.widgets import DevModeCard

if TYPE_CHECKING:
    from bui.manager.app import CompartmentManagerApp


def _dir_usage(path: Path) -> tuple[int, int]:
    """Return ``(total_bytes, file_count)`` for a directory without following symlinks."""
    total_bytes = 0
    file_count = 0
    if not path.exists():
        return 0, 0
    for root, _dirs, files in os.walk(path, followlinks=False):
        for name in files:
            fp = Path(root) / name
            try:
                st = fp.lstat()
                file_count += 1
                if not fp.is_symlink():
                    total_bytes += st.st_size
            except OSError:
                pass
    return total_bytes, file_count


def _flatten_process_tree(roots: list[ProcessInfo]) -> list[tuple[str, ProcessInfo]]:
    """Flatten process tree into ``(tree_prefix_label, ProcessInfo)`` display rows."""
    rows: list[tuple[str, ProcessInfo]] = []

    def _walk(nodes: list[ProcessInfo], prefix: str) -> None:
        for idx, node in enumerate(nodes):
            is_last = idx == len(nodes) - 1
            branch = "└─ " if is_last else "├─ "
            rows.append((f"{prefix}{branch}{node.pid}", node))
            child_prefix = prefix + ("   " if is_last else "│  ")
            _walk(node.children, child_prefix)

    _walk(roots, "")
    return rows


class SandboxAppPickerModal(ModalScreen[DesktopEntryInfo | None]):
    """Searchable picker over host ``.desktop`` applications to sandbox in a compartment."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(
        self,
        compartment_name: str,
        *,
        search_dirs: list[Path] | tuple[Path, ...] | None = None,
    ) -> None:
        super().__init__()
        self._compartment_name = compartment_name
        self._search_dirs = search_dirs
        self._all_entries: list[DesktopEntryInfo] = []
        self._filtered: list[DesktopEntryInfo] = []

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal picker-modal", id="sandbox-app-picker"):
            yield Label(f"Sandbox an App into '{self._compartment_name}'", classes="modal-title")
            yield Input(placeholder="Filter apps by name or ID...", id="app-search-input")
            yield DataTable(id="host-apps-table", cursor_type="row", zebra_stripes=True)
            yield Static("", classes="modal-error", id="app-picker-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="app-picker-cancel-btn", variant="default")
                yield Button("Add Sandboxed App", id="app-picker-add-btn", variant="success")

    def on_mount(self) -> None:
        table = self.query_one("#host-apps-table", DataTable)
        table.add_columns("Application", "Desktop ID", "Comment")
        self._all_entries = discover_host_desktop_entries(search_dirs=self._search_dirs)
        self._populate("")
        self.query_one("#app-search-input", Input).focus()

    def _populate(self, query: str) -> None:
        q = query.strip().lower()
        if q:
            self._filtered = [
                e
                for e in self._all_entries
                if q in f"{e.name} {e.desktop_id} {e.comment}".lower()
            ]
        else:
            self._filtered = list(self._all_entries)

        table = self.query_one("#host-apps-table", DataTable)
        table.clear(columns=False)
        for entry in self._filtered:
            table.add_row(entry.name, entry.desktop_id, entry.comment[:40], key=entry.desktop_id)
        if self._filtered:
            table.move_cursor(row=0)

    @on(Input.Changed, "#app-search-input")
    def on_search_changed(self, event: Input.Changed) -> None:
        self._populate(event.value)

    def _select_current(self) -> None:
        if not self._filtered:
            self.query_one("#app-picker-error", Static).update("No matching application selected.")
            return
        table = self.query_one("#host-apps-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self._filtered):
            idx = 0
        self.dismiss(self._filtered[idx])

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#app-picker-cancel-btn")
    def on_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#app-picker-add-btn")
    def on_add(self) -> None:
        self._select_current()

    @on(DataTable.RowSelected, "#host-apps-table")
    def on_row_selected(self) -> None:
        self._select_current()


class AddMountModal(ModalScreen[BoundDirectory | None]):
    """Modal for adding a host directory bind mount to a compartment."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal", id="add-mount-modal"):
            yield Label("Add Host Mount", classes="modal-title")
            yield Label("Host path:", classes="modal-label")
            yield Input(placeholder="/home/user/projects/myapp", id="mount-path-input")
            yield Checkbox("Read-write (unchecked = read-only)", value=False, id="mount-rw-checkbox")
            yield Static("", classes="modal-error", id="mount-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="mount-cancel-btn", variant="default")
                yield Button("Add Mount", id="mount-ok-btn", variant="success")

    def on_mount(self) -> None:
        self.query_one("#mount-path-input", Input).focus()

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#mount-cancel-btn")
    def on_cancel(self) -> None:
        self.dismiss(None)

    def _submit(self) -> None:
        raw = self.query_one("#mount-path-input", Input).value.strip()
        if not raw:
            self.query_one("#mount-error", Static).update("Enter a host path.")
            return
        rw = self.query_one("#mount-rw-checkbox", Checkbox).value
        self.dismiss(BoundDirectory(path=Path(raw).expanduser().resolve(), readonly=not rw))

    @on(Button.Pressed, "#mount-ok-btn")
    def on_ok(self) -> None:
        self._submit()

    @on(Input.Submitted, "#mount-path-input")
    def on_submitted(self) -> None:
        self._submit()


class AddShimModal(ModalScreen[dict[str, Any] | None]):
    """Modal for creating a CLI shim bound to a compartment."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal", id="add-shim-modal"):
            yield Label("Add CLI Shim (~/.local/bin)", classes="modal-title")
            yield Label("Target binary (host path/name or /home/sandbox/...):", classes="modal-label")
            yield Input(placeholder="e.g., pi, /usr/bin/node, /home/sandbox/.deno/bin/deno", id="shim-target-input")
            yield Label("Custom shim name (optional):", classes="modal-label")
            yield Input(placeholder="Defaults to binary name (e.g., pi-work)", id="shim-name-input")
            yield Checkbox("Bind current directory read-write (--bind-cwd)", value=True, id="shim-bind-cwd")
            yield Static("", classes="modal-error", id="shim-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="shim-cancel-btn", variant="default")
                yield Button("Create Shim", id="shim-ok-btn", variant="success")

    def on_mount(self) -> None:
        self.query_one("#shim-target-input", Input).focus()

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#shim-cancel-btn")
    def on_cancel(self) -> None:
        self.dismiss(None)

    def _submit(self) -> None:
        target = self.query_one("#shim-target-input", Input).value.strip()
        if not target:
            self.query_one("#shim-error", Static).update("Enter a target binary path or name.")
            return
        shim_name = self.query_one("#shim-name-input", Input).value.strip() or None
        bind_cwd = self.query_one("#shim-bind-cwd", Checkbox).value
        self.dismiss({"target": target, "shim_name": shim_name, "bind_cwd": bool(bind_cwd)})

    @on(Button.Pressed, "#shim-ok-btn")
    def on_ok(self) -> None:
        self._submit()

    @on(Input.Submitted, "#shim-target-input")
    def on_submitted(self) -> None:
        self._submit()


class PolicyEditorModal(ModalScreen[bool]):
    """Reusable full-profile editor embedding ``bui.tui``'s sandbox configuration tab."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, profile_path: Path) -> None:
        super().__init__()
        self._profile_path = profile_path
        self._profile = Profile(profile_path)
        self._config, _warnings = self._profile.load(["/bin/bash"])
        self._sync: ConfigSyncManager | None = None

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal policy-editor-modal", id="policy-editor-modal"):
            yield Label(f"Edit Base Profile: {self._profile.name}", classes="modal-title")
            with VerticalScroll(id="policy-editor-scroll"):
                yield from compose_sandbox_tab(self._on_dev_mode_change)
            yield Static("", classes="modal-error", id="policy-editor-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="policy-editor-cancel-btn", variant="default")
                yield Button("Save Profile", id="policy-editor-save-btn", variant="success")

    def on_mount(self) -> None:
        self._sync = ConfigSyncManager(self, self._config)
        self._sync.sync_ui_from_config()
        self._sync.sync_dev_mode(DevModeCard)

    def _on_dev_mode_change(self, mode: str) -> None:
        self._config.vfs.dev_mode = mode

    def action_cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#policy-editor-cancel-btn")
    def on_cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#policy-editor-save-btn")
    def on_save(self) -> None:
        if self._sync is not None:
            self._sync.sync_config_from_ui()
        try:
            self._profile.save(self._config)
            self.dismiss(True)
        except ProfileError as e:
            self.query_one("#policy-editor-error", Static).update(str(e))


class CompartmentInspectorScreen(Screen):
    """Tabbed per-compartment live inspector and editor."""

    BINDINGS = [
        Binding("escape", "back", "Back", show=True),
        Binding("b", "back", "Back", show=False),
        Binding("a", "net_allow_selected", "Allow Domain", show=True),
        Binding("x", "net_block_selected", "Block Domain", show=True),
        Binding("w", "net_toggle_cut", "Cut/Restore Net", show=True),
        Binding("r", "refresh_inspector", "Refresh", show=True),
    ]

    def __init__(self, compartment_name: str) -> None:
        super().__init__()
        self.compartment_name = compartment_name
        self._compartment: Compartment | None = None
        self._snapshots: list[InstanceSnapshot] = []
        self._proc_rows: list[tuple[InstanceSnapshot, ProcessInfo]] = []
        self._dns_log_rows: list[tuple[InstanceSnapshot, dict[str, Any]]] = []
        self._net_statuses: list[tuple[InstanceSnapshot, dict[str, Any]]] = []
        self._net_cut: bool = False
        self._launcher_rows: list[tuple[str, str]] = []  # (kind: "desktop"|"shim", id)
        self._restart_required: bool = False

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("", id="inspector-header")
        with Horizontal(id="restart-banner", classes="hidden"):
            yield Static(
                "⚠ Policy/mount changes saved — Restart required to apply to running instance(s).",
                id="restart-banner-text",
            )
            yield Button("Restart Now", id="btn-restart-compartment", variant="warning")

        with TabbedContent(id="inspector-tabs"):
            with TabPane("Processes", id="tab-processes"):
                yield DataTable(id="proc-table", cursor_type="row", zebra_stripes=True)
                yield Static("No running processes in this compartment.", id="proc-empty", classes="hidden")
                with Horizontal(classes="inspector-actions"):
                    yield Button("Kill Selected PID", id="btn-kill-pid", variant="error")
                    yield Button("Refresh", id="btn-proc-refresh", variant="default")

            with TabPane("Network", id="tab-network"):
                yield Static("", id="net-summary")
                yield DataTable(id="dns-log-table", cursor_type="row", zebra_stripes=True)
                yield Static(
                    "No DNS queries recorded yet.",
                    id="dns-log-empty",
                    classes="hidden",
                )
                with Horizontal(classes="inspector-actions", id="net-actions"):
                    yield Button("Cut Network", id="btn-net-toggle-cut", variant="error")
                    yield Button("Allow Domain", id="btn-net-allow", variant="success")
                    yield Button("Block Domain", id="btn-net-block", variant="error")
                    yield Checkbox("Persist to compartment", value=False, id="net-persist-checkbox")
                    yield Button("Refresh", id="btn-net-refresh", variant="default")

            with TabPane("Apps & Launchers", id="tab-apps"):
                yield DataTable(id="launchers-table", cursor_type="row", zebra_stripes=True)
                yield Static("No launchers configured yet.", id="launchers-empty", classes="hidden")
                with Horizontal(classes="inspector-actions"):
                    yield Button("Sandbox an App", id="btn-sandbox-app", variant="success")
                    yield Button("Add CLI Shim", id="btn-add-shim", variant="primary")
                    yield Button("Remove Selected", id="btn-remove-launcher", variant="error")

            with TabPane("Storage & Mounts", id="tab-storage"):
                yield Static("", id="home-usage")
                yield DataTable(id="mounts-table", cursor_type="row", zebra_stripes=True)
                with Horizontal(classes="inspector-actions"):
                    yield Button("Add Mount", id="btn-add-mount", variant="success")
                    yield Button("Remove Mount", id="btn-remove-mount", variant="error")
                    yield Button("Reset Home", id="btn-inspector-reset", variant="warning")

            with TabPane("Policy", id="tab-policy"):
                with VerticalScroll(id="policy-form-scroll"):
                    yield Label("Base Policy:", classes="modal-label")
                    yield Select([("untrusted", "untrusted")], value="untrusted", allow_blank=False, id="insp-policy-select")
                    yield Label("Color Tag:", classes="modal-label")
                    yield Select([(c, c) for c in COMPARTMENT_COLORS], value="blue", allow_blank=False, id="insp-color-select")
                    yield Checkbox("Disposable (tmpfs home)", value=False, id="insp-disposable")
                    yield Label("Description:", classes="modal-label")
                    yield Input(placeholder="Description", id="insp-description")
                    yield Label("Extra D-Bus talk rules (comma-separated):", classes="modal-label")
                    yield Input(placeholder="e.g., org.mpris.MediaPlayer2.*", id="insp-dbus-talk")
                with Horizontal(classes="inspector-actions"):
                    yield Button("Save Overrides", id="btn-save-policy", variant="success")
                    yield Button("Edit Base Profile (bui.tui)", id="btn-edit-base-profile", variant="primary")

        yield Static("Ready", id="inspector-status")
        yield Footer()

    def on_mount(self) -> None:
        proc_table = self.query_one("#proc-table", DataTable)
        proc_table.add_columns("Host PID (Tree)", "Inner PID", "State", "RSS", "Instance", "Command")

        dns_table = self.query_one("#dns-log-table", DataTable)
        dns_table.add_columns("Time", "Hostname", "Status", "Mode", "Instance")

        launchers_table = self.query_one("#launchers-table", DataTable)
        launchers_table.add_columns("Type", "ID / Name", "Target / Label")

        mounts_table = self.query_one("#mounts-table", DataTable)
        mounts_table.add_columns("Mode", "Host Path")

        self.refresh_all(reload_form=True)
        if self.manager_app.refresh_interval > 0:
            self.set_interval(self.manager_app.refresh_interval, self._poll_live_views)

    def _set_status(self, message: str) -> None:
        self.query_one("#inspector-status", Static).update(message)

    def _is_running(self) -> bool:
        return len(self._snapshots) > 0

    def _mark_restart_required_if_running(self) -> None:
        if self._is_running():
            self._restart_required = True
            self._update_restart_banner()

    def _update_restart_banner(self) -> None:
        banner = self.query_one("#restart-banner", Horizontal)
        if self._restart_required and self._is_running():
            banner.remove_class("hidden")
        else:
            banner.add_class("hidden")

    def _poll_live_views(self) -> None:
        self._reload_snapshots()
        self._render_header()
        self._render_processes()
        self._render_network()
        self._update_restart_banner()

    def refresh_all(self, *, reload_form: bool = False) -> None:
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
        self._render_processes()
        self._render_network()
        self._render_launchers()
        self._render_storage()
        if reload_form:
            self._populate_policy_form()
        self._update_restart_banner()

    def _reload_snapshots(self) -> None:
        all_snaps = inspect_all_running(
            prune_stale=True,
            running_dir=self.manager_app.running_dir,
            proc_root=self.manager_app.proc_root,
        )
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
        cpu_str = format_cpu_usec(sum(cpu_vals) if cpu_vals else None)

        header = Text()
        header.append(f"● {comp.name}", style=f"bold {hex_col}")
        header.append(
            f"   |   Policy: {comp.policy}   |   Status: {status_text}   |   "
            f"Procs: {total_procs}   |   Mem: {format_bytes(total_mem)}   |   CPU: {cpu_str}"
        )
        self.query_one("#inspector-header", Static).update(header)

    def _render_processes(self) -> None:
        table = self.query_one("#proc-table", DataTable)
        empty = self.query_one("#proc-empty", Static)
        table.clear(columns=False)
        self._proc_rows = []

        for snap in self._snapshots:
            for tree_label, proc in _flatten_process_tree(snap.process_tree):
                self._proc_rows.append((snap, proc))
                ns_str = str(proc.ns_pid) if proc.ns_pid is not None else "-"
                rss_str = format_bytes(proc.rss_bytes) if proc.rss_bytes else "-"
                table.add_row(
                    tree_label,
                    ns_str,
                    proc.state,
                    rss_str,
                    snap.instance.instance_id,
                    proc.cmdline,
                )

        if self._proc_rows:
            empty.add_class("hidden")
            table.remove_class("hidden")
        else:
            table.add_class("hidden")
            empty.remove_class("hidden")

    def _controllable_snapshots(self) -> list[InstanceSnapshot]:
        return [s for s in self._snapshots if s.instance.net_control_socket]

    def _render_network(self) -> None:
        summary_widget = self.query_one("#net-summary", Static)
        table = self.query_one("#dns-log-table", DataTable)
        empty = self.query_one("#dns-log-empty", Static)
        cut_btn = self.query_one("#btn-net-toggle-cut", Button)

        prev_row = table.cursor_row if table.row_count else 0

        self._net_statuses = []
        self._dns_log_rows = []
        controllable = self._controllable_snapshots()

        for snap in controllable:
            try:
                client = connect_instance_net_control(snap.instance)
                client.timeout = 0.75
                st = client.status()
                self._net_statuses.append((snap, st))
                entries = client.get_dns_log(limit=200)
                for entry in entries:
                    self._dns_log_rows.append((snap, entry))
            except NetControlError:
                continue

        # Sort newest DNS queries first so live activity is immediately visible at top
        self._dns_log_rows.sort(key=lambda item: float(item[1].get("ts", 0.0)), reverse=True)

        if self._net_statuses:
            self._net_cut = any(bool(st.get("cut")) for _, st in self._net_statuses)
            first_st = self._net_statuses[0][1]
            fw = first_st.get("firewall", {})
            dns = first_st.get("dns", {})
            ip_mode = fw.get("ip_mode", "off")
            ip_cidrs = fw.get("ip_cidrs", [])
            dns_mode = dns.get("mode", "off")
            dns_hosts = dns.get("hosts", [])

            ip_desc = f"{ip_mode} ({', '.join(ip_cidrs[:4])}{'...' if len(ip_cidrs) > 4 else ''})" if ip_cidrs else ip_mode
            dns_desc = f"{dns_mode} ({', '.join(dns_hosts[:4])}{'...' if len(dns_hosts) > 4 else ''})" if dns_hosts else dns_mode

            text = Text()
            if self._net_cut:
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
        else:
            self._net_cut = False
            summary_widget.remove_class("net-cut-active")
            cut_btn.label = "Cut Network"
            cut_btn.variant = "error"
            comp = self._compartment
            if comp is not None:
                net = comp.network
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
        for snap, entry in self._dns_log_rows:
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

        if self._dns_log_rows:
            empty.add_class("hidden")
            table.remove_class("hidden")
            if prev_row is not None and 0 <= prev_row < len(self._dns_log_rows):
                table.move_cursor(row=prev_row)
        else:
            table.add_class("hidden")
            empty.remove_class("hidden")
            if not self._net_statuses:
                empty.update(
                    "No live DNS stream available. Launch this compartment with pasta network filtering to inspect and steer DNS live."
                )
            else:
                empty.update("No DNS queries recorded yet. Waiting for sandbox network activity...")

    def _render_launchers(self) -> None:
        table = self.query_one("#launchers-table", DataTable)
        empty = self.query_one("#launchers-empty", Static)
        table.clear(columns=False)
        self._launcher_rows = []

        desktop_items = list_managed_desktop_entries(
            compartment=self.compartment_name,
            applications_dir=self.manager_app.applications_dir,
        )
        for item in desktop_items:
            self._launcher_rows.append(("desktop", item.entry_id))
            table.add_row(".desktop", item.entry_id, item.name)

        shim_items = list_shims(
            compartment=self.compartment_name,
            bin_dir=self.manager_app.bin_dir,
        )
        for shim in shim_items:
            self._launcher_rows.append(("shim", shim.name))
            table.add_row("CLI shim", shim.name, shim.target_binary)

        if self._launcher_rows:
            empty.add_class("hidden")
            table.remove_class("hidden")
        else:
            table.add_class("hidden")
            empty.remove_class("hidden")

    def _render_storage(self) -> None:
        comp = self._compartment
        if comp is None:
            return
        usage_widget = self.query_one("#home-usage", Static)
        if comp.disposable:
            usage_widget.update("Home directory: Disposable (tmpfs in RAM — wiped on exit)")
        else:
            home_dir = comp.get_home_dir(self.manager_app.base_dir)
            total_bytes, file_count = _dir_usage(home_dir)
            usage_widget.update(
                f"Persistent home: {home_dir}   ({format_bytes(total_bytes)}, {file_count} file(s))"
            )

        table = self.query_one("#mounts-table", DataTable)
        table.clear(columns=False)
        for bd in comp.bound_dirs:
            mode = "dev" if bd.device else ("ro" if bd.readonly else "rw")
            table.add_row(mode, str(bd.path))

    def _populate_policy_form(self) -> None:
        comp = self._compartment
        if comp is None:
            return
        policies = [p.name for p in Profile.list_profiles(self.manager_app.profiles_dir)]
        for builtin in ("untrusted", "ai-cli", "ai-gui-electron", "browser"):
            if builtin not in policies:
                policies.append(builtin)
        if comp.policy not in policies:
            policies.insert(0, comp.policy)

        policy_select = self.query_one("#insp-policy-select", Select)
        policy_select.set_options([(p, p) for p in policies])
        policy_select.value = comp.policy

        self.query_one("#insp-color-select", Select).value = comp.color
        self.query_one("#insp-disposable", Checkbox).value = comp.disposable
        self.query_one("#insp-description", Input).value = comp.description
        self.query_one("#insp-dbus-talk", Input).value = ", ".join(comp.dbus_talk)

    # ------------------------------------------------------------------
    # Actions & Handlers
    # ------------------------------------------------------------------
    def action_back(self) -> None:
        self.manager_app.refresh_compartments()
        self.app.pop_screen()

    def action_refresh_inspector(self) -> None:
        self.refresh_all(reload_form=False)
        self._set_status("Refreshed")

    @on(Button.Pressed, "#btn-proc-refresh")
    def _on_proc_refresh(self) -> None:
        self.action_refresh_inspector()

    @on(Button.Pressed, "#btn-net-refresh")
    def _on_net_refresh(self) -> None:
        self._poll_live_views()
        self._set_status("Refreshed live network status")

    def _selected_dns_hostname(self) -> str | None:
        if not self._dns_log_rows:
            return None
        table = self.query_one("#dns-log-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self._dns_log_rows):
            idx = 0
        hostname = str(self._dns_log_rows[idx][1].get("hostname", "")).strip()
        return hostname or None

    def _persist_dns_state(self, dns_state: dict[str, Any]) -> None:
        if self._compartment is None:
            return
        mode = str(dns_state.get("mode", "off"))
        hosts = [str(h) for h in dns_state.get("hosts", [])]
        self._compartment.network.hostname_mode = mode
        self._compartment.network.extra_hosts = hosts
        save_compartment(self._compartment, base_dir=self.manager_app.base_dir)

    def _apply_live_dns_action(self, action: str) -> None:
        controllable = self._controllable_snapshots()
        if not controllable:
            self._set_status("No active live network controller for this compartment")
            return
        hostname = self._selected_dns_hostname()
        if not hostname:
            self._set_status("No DNS query selected")
            return

        last_status: dict[str, Any] | None = None
        errors: list[str] = []
        for snap in controllable:
            try:
                client = connect_instance_net_control(snap.instance)
                if action == "allow":
                    last_status = client.allow_host(hostname)
                else:
                    last_status = client.block_host(hostname)
            except NetControlError as e:
                errors.append(str(e))

        if last_status is None:
            self._set_status(f"Error: {errors[0] if errors else 'Network control failed'}")
            return

        persisted = False
        if self.query_one("#net-persist-checkbox", Checkbox).value:
            try:
                self._persist_dns_state(last_status.get("dns", {}))
                persisted = True
            except CompartmentError as e:
                self._set_status(f"Live rule applied, but failed to persist: {e}")
                self._render_network()
                return

        verb = "Allowed" if action == "allow" else "Blocked"
        suffix = " (persisted)" if persisted else " (live)"
        self._render_network()
        self._set_status(f"{verb} '{hostname}'{suffix}")

    def action_net_allow_selected(self) -> None:
        self._apply_live_dns_action("allow")

    def action_net_block_selected(self) -> None:
        self._apply_live_dns_action("block")

    def action_net_toggle_cut(self) -> None:
        controllable = self._controllable_snapshots()
        if not controllable:
            self._set_status("No active live network controller for this compartment")
            return

        target_cut = not self._net_cut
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

        self._render_network()
        if applied == 0:
            self._set_status(f"Error: {last_err or 'Failed to toggle network'}")
        elif target_cut:
            self._set_status(f"Cut network egress for '{self.compartment_name}'")
        else:
            self._set_status(f"Restored network egress for '{self.compartment_name}'")

    @on(Button.Pressed, "#btn-net-toggle-cut")
    def _on_btn_net_toggle_cut(self) -> None:
        self.action_net_toggle_cut()

    @on(Button.Pressed, "#btn-net-allow")
    def _on_btn_net_allow(self) -> None:
        self.action_net_allow_selected()

    @on(Button.Pressed, "#btn-net-block")
    def _on_btn_net_block(self) -> None:
        self.action_net_block_selected()

    @on(Button.Pressed, "#btn-kill-pid")
    def _on_kill_pid(self) -> None:
        if not self._proc_rows:
            self._set_status("No running process selected")
            return
        table = self.query_one("#proc-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self._proc_rows):
            idx = 0
        snap, proc = self._proc_rows[idx]

        def _on_confirm(confirmed: bool) -> None:
            if not confirmed:
                return
            try:
                kill_pid_in_instance(
                    snap.instance,
                    proc.pid,
                    sig=signal.SIGTERM,
                    proc_root=self.manager_app.proc_root,
                )
                self._set_status(f"Sent SIGTERM to PID {proc.pid}")
            except RuntimeControlError as e:
                self._set_status(f"Error: {e}")
            self._poll_live_views()

        self.app.push_screen(
            ConfirmActionModal(
                f"Kill PID {proc.pid}?",
                f"Send SIGTERM to process {proc.pid} ({proc.cmdline})?",
                confirm_label="Kill PID",
                confirm_variant="error",
            ),
            _on_confirm,
        )

    @on(Button.Pressed, "#btn-sandbox-app")
    def _on_sandbox_app(self) -> None:
        search_dirs = getattr(self.manager_app, "host_desktop_dirs", None)

        def _on_picked(entry: DesktopEntryInfo | None) -> None:
            if entry is None:
                return
            try:
                created = add_desktop_entry(
                    self.compartment_name,
                    str(entry.path),
                    base_dir=self.manager_app.base_dir,
                    applications_dir=self.manager_app.applications_dir,
                    icons_dir=self.manager_app.icons_dir,
                    search_dirs=search_dirs,
                )
                self.refresh_all(reload_form=False)
                self._set_status(f"Created .desktop launcher: {created.name}")
            except DesktopEntryError as e:
                self._set_status(f"Error: {e}")

        self.app.push_screen(
            SandboxAppPickerModal(self.compartment_name, search_dirs=search_dirs),
            _on_picked,
        )

    @on(Button.Pressed, "#btn-add-shim")
    def _on_add_shim(self) -> None:
        def _on_result(res: dict[str, Any] | None) -> None:
            if not res:
                return
            try:
                shim = add_shim(
                    self.compartment_name,
                    res["target"],
                    shim_name=res["shim_name"],
                    bind_cwd=res["bind_cwd"],
                    base_dir=self.manager_app.base_dir,
                    bin_dir=self.manager_app.bin_dir,
                )
                self.refresh_all(reload_form=False)
                self._set_status(f"Created CLI shim: {shim.name}")
            except ShimError as e:
                self._set_status(f"Error: {e}")

        self.app.push_screen(AddShimModal(), _on_result)

    @on(Button.Pressed, "#btn-remove-launcher")
    def _on_remove_launcher(self) -> None:
        if not self._launcher_rows:
            self._set_status("No launcher selected")
            return
        table = self.query_one("#launchers-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self._launcher_rows):
            idx = 0
        kind, item_id = self._launcher_rows[idx]
        try:
            if kind == "desktop":
                remove_desktop_entry(
                    item_id,
                    base_dir=self.manager_app.base_dir,
                    applications_dir=self.manager_app.applications_dir,
                    icons_dir=self.manager_app.icons_dir,
                )
            else:
                remove_shim(
                    item_id,
                    base_dir=self.manager_app.base_dir,
                    bin_dir=self.manager_app.bin_dir,
                )
            self.refresh_all(reload_form=False)
            self._set_status(f"Removed {kind} launcher '{item_id}'")
        except (DesktopEntryError, ShimError) as e:
            self._set_status(f"Error: {e}")

    @on(Button.Pressed, "#btn-add-mount")
    def _on_add_mount(self) -> None:
        def _on_result(bd: BoundDirectory | None) -> None:
            if bd is None or self._compartment is None:
                return
            self._compartment.bound_dirs.append(bd)
            save_compartment(self._compartment, base_dir=self.manager_app.base_dir)
            self._render_storage()
            self._mark_restart_required_if_running()
            self._set_status(f"Added mount: {bd}")

        self.app.push_screen(AddMountModal(), _on_result)

    @on(Button.Pressed, "#btn-remove-mount")
    def _on_remove_mount(self) -> None:
        if self._compartment is None or not self._compartment.bound_dirs:
            self._set_status("No mount selected")
            return
        table = self.query_one("#mounts-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self._compartment.bound_dirs):
            idx = 0
        removed = self._compartment.bound_dirs.pop(idx)
        save_compartment(self._compartment, base_dir=self.manager_app.base_dir)
        self._render_storage()
        self._mark_restart_required_if_running()
        self._set_status(f"Removed mount: {removed}")

    @on(Button.Pressed, "#btn-inspector-reset")
    def _on_reset_home(self) -> None:
        def _on_confirm(confirmed: bool) -> None:
            if not confirmed:
                return
            try:
                reset_compartment(self.compartment_name, base_dir=self.manager_app.base_dir)
                self.refresh_all(reload_form=False)
                self._set_status(f"Reset home directory for '{self.compartment_name}'")
            except CompartmentError as e:
                self._set_status(f"Error: {e}")

        self.app.push_screen(
            ConfirmActionModal(
                f"Reset home for '{self.compartment_name}'?",
                "Permanently wipe all files in the compartment's persistent home directory?",
                confirm_label="Reset Home",
                confirm_variant="warning",
            ),
            _on_confirm,
        )

    @on(Button.Pressed, "#btn-save-policy")
    def _on_save_policy(self) -> None:
        if self._compartment is None:
            return
        new_policy = str(self.query_one("#insp-policy-select", Select).value)
        new_color = str(self.query_one("#insp-color-select", Select).value)
        new_disposable = bool(self.query_one("#insp-disposable", Checkbox).value)
        new_desc = self.query_one("#insp-description", Input).value.strip()
        raw_talk = self.query_one("#insp-dbus-talk", Input).value.strip()
        new_talk = [x.strip() for x in raw_talk.split(",") if x.strip()]

        immutable_changed = (
            new_policy != self._compartment.policy
            or new_disposable != self._compartment.disposable
            or new_talk != self._compartment.dbus_talk
        )

        self._compartment.policy = new_policy
        self._compartment.color = new_color
        self._compartment.disposable = new_disposable
        self._compartment.description = new_desc
        self._compartment.dbus_talk = new_talk

        try:
            save_compartment(self._compartment, base_dir=self.manager_app.base_dir)
        except CompartmentError as e:
            self._set_status(f"Error: {e}")
            return

        self._render_header()
        self._render_storage()
        if immutable_changed:
            self._mark_restart_required_if_running()
        self._set_status("Saved compartment policy overrides")

    @on(Button.Pressed, "#btn-edit-base-profile")
    def _on_edit_base_profile(self) -> None:
        if self._compartment is None:
            return
        profile_name = self._compartment.policy
        profile_path = (
            Path(profile_name).expanduser()
            if "/" in profile_name
            else self.manager_app.profiles_dir / f"{profile_name}.json"
        )
        if not profile_path.exists():
            self._set_status(f"Profile file not found: {profile_path}")
            return

        def _on_saved(saved: bool) -> None:
            if not saved:
                return
            self._mark_restart_required_if_running()
            self._set_status(f"Updated base profile '{profile_name}'")

        try:
            modal = PolicyEditorModal(profile_path)
        except (ProfileError, ProfileValidationError) as e:
            self._set_status(f"Error loading profile: {e}")
            return
        self.app.push_screen(modal, _on_saved)

    @on(Button.Pressed, "#btn-restart-compartment")
    def _on_restart_compartment(self) -> None:
        if not self._snapshots:
            self._restart_required = False
            self._update_restart_banner()
            return
        cmds_to_relaunch = [list(s.instance.command) for s in self._snapshots if s.instance.command]
        for snap in list(self._snapshots):
            kill_instance(
                snap.instance,
                running_dir=self.manager_app.running_dir,
                proc_root=self.manager_app.proc_root,
            )
        self._restart_required = False
        for cmd in cmds_to_relaunch:
            self.manager_app._spawn_launcher(self.compartment_name, cmd, detach=True)
        self.refresh_all(reload_form=False)
        self._set_status(f"Restarted '{self.compartment_name}' ({len(cmds_to_relaunch)} instance(s))")
