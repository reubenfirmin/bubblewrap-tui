"""Processes tab widget for CompartmentInspectorScreen."""

from __future__ import annotations

import signal
from typing import TYPE_CHECKING

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Static

from bui.core.fileutils import sanitize_terminal_text
from bui.core.runtime import InstanceSnapshot, ProcessInfo, RuntimeControlError, format_bytes
from bui.manager.modals import ConfirmActionModal
from bui.manager.tabs.messages import InspectorStatus, LivePollRequested, RefreshRequested

if TYPE_CHECKING:
    from bui.manager.app import CompartmentManagerApp


def flatten_process_tree(roots: list[ProcessInfo]) -> list[tuple[str, ProcessInfo]]:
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


class ProcessesTab(Vertical):
    """Self-contained tab displaying host+inner process tree and per-PID kill."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.proc_rows: list[tuple[InstanceSnapshot, ProcessInfo]] = []

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        yield DataTable(id="proc-table", cursor_type="row", zebra_stripes=True)
        yield Static("No running processes in this compartment.", id="proc-empty", classes="hidden")
        with Horizontal(classes="inspector-actions"):
            yield Button("Kill Selected PID", id="btn-kill-pid", variant="error")
            yield Button("Refresh", id="btn-proc-refresh", variant="default")

    def on_mount(self) -> None:
        self.query_one("#proc-table", DataTable).add_columns(
            "Host PID (Tree)", "Inner PID", "State", "RSS", "Instance", "Command"
        )

    def render_snapshots(self, snapshots: list[InstanceSnapshot]) -> None:
        table = self.query_one("#proc-table", DataTable)
        empty = self.query_one("#proc-empty", Static)
        table.clear(columns=False)
        self.proc_rows = []

        for snap in snapshots:
            for tree_label, proc in flatten_process_tree(snap.process_tree):
                self.proc_rows.append((snap, proc))
                ns_str = str(proc.ns_pid) if proc.ns_pid is not None else "-"
                rss_str = format_bytes(proc.rss_bytes) if proc.rss_bytes else "-"
                table.add_row(
                    Text(tree_label),
                    ns_str,
                    Text(sanitize_terminal_text(proc.state)),
                    rss_str,
                    Text(sanitize_terminal_text(snap.instance.instance_id)),
                    Text(sanitize_terminal_text(proc.cmdline)),
                )

        if self.proc_rows:
            empty.add_class("hidden")
            table.remove_class("hidden")
        else:
            table.add_class("hidden")
            empty.remove_class("hidden")

    @on(Button.Pressed, "#btn-proc-refresh")
    def _on_refresh(self) -> None:
        self.post_message(RefreshRequested(recalc_usage=False))

    @on(Button.Pressed, "#btn-kill-pid")
    def _on_kill_pid(self) -> None:
        if not self.proc_rows:
            self.post_message(InspectorStatus("No running process selected"))
            return
        table = self.query_one("#proc-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self.proc_rows):
            idx = 0
        snap, proc = self.proc_rows[idx]

        def _on_confirm(confirmed: bool) -> None:
            if not confirmed:
                return
            import bui.manager.inspector as insp_mod

            try:
                insp_mod.kill_pid_in_instance(
                    snap.instance,
                    proc.pid,
                    sig=signal.SIGTERM,
                    proc_root=self.manager_app.proc_root,
                )
                self.post_message(InspectorStatus(f"Sent SIGTERM to PID {proc.pid}"))
            except RuntimeControlError as e:
                self.post_message(InspectorStatus(f"Error: {e}"))
            self.post_message(LivePollRequested())

        safe_cmd = sanitize_terminal_text(proc.cmdline)
        self.app.push_screen(
            ConfirmActionModal(
                f"Kill PID {proc.pid}?",
                f"Send SIGTERM to process {proc.pid} ({safe_cmd})?",
                confirm_label="Kill PID",
                confirm_variant="error",
            ),
            _on_confirm,
        )
