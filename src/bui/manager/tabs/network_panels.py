"""Sub-panel widgets for the live Network tab (Listening Ports and DNS Log)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.coordinate import Coordinate
from textual.widgets import Button, DataTable, Static

from bui.core.fileutils import sanitize_terminal_text
from bui.core.runtime import InstanceSnapshot
from bui.manager.tabs.network_models import PortRow, format_exposure_cell


class ListeningPortsPanel(Vertical):
    """Scroll-preserving Listening Ports & Host Forwards panel."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.rows: list[PortRow] = []
        self._last_render_sig: list[tuple[Any, ...]] | None = None

    def compose(self) -> ComposeResult:
        with Horizontal(id="ports-bar"):
            yield Static("Listening Ports & Host Forwards", id="ports-header")
            yield Button("Expose Port", id="btn-port-expose", variant="primary")
            yield Button("Unexpose", id="btn-port-unexpose", variant="warning")
        yield DataTable(id="ports-table", cursor_type="row", zebra_stripes=True, classes="hidden")

    def on_mount(self) -> None:
        self.query_one("#ports-table", DataTable).add_columns(
            "Proto", "Sandbox", "Process", "Host Exposure", "Instance"
        )

    def selected_row(self) -> PortRow | None:
        if not self.rows:
            return None
        table = self.query_one("#ports-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self.rows):
            idx = 0
        return self.rows[idx]

    def update_rows(
        self,
        new_rows: list[PortRow],
        *,
        listening_count: int,
        exposed_count: int,
    ) -> None:
        """Render ``new_rows`` in place without resetting cursor/scroll when scrolled."""
        header = self.query_one("#ports-header", Static)
        table = self.query_one("#ports-table", DataTable)

        prev_rows = list(self.rows)
        prev_row = table.cursor_row if table.row_count else 0
        prev_key = (
            prev_rows[prev_row].row_key
            if prev_rows and prev_row is not None and 0 <= prev_row < len(prev_rows)
            else None
        )
        prev_scroll_x = table.scroll_x
        prev_scroll_y = table.scroll_y

        self.rows = new_rows
        port_cells: list[tuple[PortRow, tuple[Any, ...]]] = [
            (
                prow,
                (
                    Text(sanitize_terminal_text(prow.proto)),
                    Text(sanitize_terminal_text(prow.sandbox_display)),
                    Text(sanitize_terminal_text(prow.process_label)),
                    format_exposure_cell(prow),
                    Text(sanitize_terminal_text(prow.instance_id)),
                ),
            )
            for prow in self.rows
        ]
        new_sig = [
            (
                prow.row_key,
                cells[0].plain if isinstance(cells[0], Text) else str(cells[0]),
                cells[1].plain if isinstance(cells[1], Text) else str(cells[1]),
                cells[2].plain if isinstance(cells[2], Text) else str(cells[2]),
                cells[3].plain if isinstance(cells[3], Text) else str(cells[3]),
                cells[4].plain if isinstance(cells[4], Text) else str(cells[4]),
            )
            for prow, cells in port_cells
        ]

        if not self.rows:
            header.update("Ports: none listening (0 exposed)")
            table.add_class("hidden")
            if self._last_render_sig != []:
                table.clear(columns=False)
                self._last_render_sig = []
            return

        header.update(
            f"Listening Ports & Host Forwards ({listening_count} listening, {exposed_count} exposed)"
        )
        table.remove_class("hidden")

        if new_sig == self._last_render_sig:
            return

        prev_keys = [r.row_key for r in prev_rows]
        new_keys = [r.row_key for r in self.rows]

        if prev_keys == new_keys and table.row_count == len(port_cells):
            # Same rows in same order (e.g. exposure toggled): update cells in place
            for row_idx, (_prow, cells) in enumerate(port_cells):
                for col_idx, val in enumerate(cells):
                    table.update_cell_at(Coordinate(row_idx, col_idx), val, update_width=True)
        else:
            table.clear(columns=False)
            for _prow, cells in port_cells:
                table.add_row(*cells)

            # Keep cursor pinned to the same port when user moved off top row;
            # if user was resting at row 0 & scroll 0, keep cursor at row 0 so a
            # brand-new port arriving at the top is immediately selected & visible.
            if prev_scroll_y == 0 and prev_row == 0:
                target_row = 0
            elif prev_key is not None and prev_key in new_keys:
                target_row = new_keys.index(prev_key)
            elif prev_row is not None:
                target_row = max(0, min(prev_row, len(self.rows) - 1))
            else:
                target_row = 0

            table.move_cursor(row=target_row, animate=False, scroll=False)
            if prev_scroll_y > 0 or prev_scroll_x > 0:
                sx, sy = prev_scroll_x, prev_scroll_y
                table.scroll_to(x=sx, y=sy, animate=False, immediate=True, force=True)
                self.call_after_refresh(
                    lambda: table.scroll_to(x=sx, y=sy, animate=False, immediate=True, force=True)
                )

        self._last_render_sig = new_sig


class DnsLogPanel(Vertical):
    """Scroll-preserving live DNS query stream panel."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.entries: list[tuple[InstanceSnapshot, dict[str, Any]]] = []
        self._last_render_sig: list[tuple[Any, ...]] | None = None

    def compose(self) -> ComposeResult:
        yield DataTable(id="dns-log-table", cursor_type="row", zebra_stripes=True)
        yield Static("No DNS queries recorded yet.", id="dns-log-empty", classes="hidden")

    def on_mount(self) -> None:
        self.query_one("#dns-log-table", DataTable).add_columns(
            "Time", "Hostname", "Status", "Mode", "Instance"
        )

    def selected_hostname(self) -> str | None:
        if not self.entries:
            return None
        table = self.query_one("#dns-log-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self.entries):
            idx = 0
        hostname = str(self.entries[idx][1].get("hostname", "")).strip()
        return hostname or None

    def update_entries(
        self,
        entries: list[tuple[InstanceSnapshot, dict[str, Any]]],
        *,
        has_net_statuses: bool,
    ) -> None:
        """Render DNS query stream without disturbing scroll position when unchanged."""
        table = self.query_one("#dns-log-table", DataTable)
        empty = self.query_one("#dns-log-empty", Static)

        prev_row = table.cursor_row if table.row_count else 0
        prev_scroll_x = table.scroll_x
        prev_scroll_y = table.scroll_y

        self.entries = entries
        if not self.entries:
            table.add_class("hidden")
            empty.remove_class("hidden")
            if self._last_render_sig != []:
                table.clear(columns=False)
                self._last_render_sig = []
            if not has_net_statuses:
                empty.update(
                    "No live DNS stream available. Launch this compartment with pasta network filtering to inspect and steer DNS live."
                )
            else:
                empty.update("No DNS queries recorded yet. Waiting for sandbox network activity...")
            return

        rows_data: list[tuple[str, Text, Text, Text, Text]] = []
        new_sig: list[tuple[Any, ...]] = []
        for snap, entry in self.entries:
            ts_val = float(entry.get("ts", 0.0))
            ts_str = datetime.fromtimestamp(ts_val).strftime("%H:%M:%S") if ts_val > 0 else "-"
            hostname = sanitize_terminal_text(str(entry.get("hostname", "")))
            action = str(entry.get("action", "allow"))
            status_cell = (
                Text("✗ blocked", style="bold #EF4444")
                if action == "block"
                else Text("✓ allowed", style="bold #22C55E")
            )
            mode = sanitize_terminal_text(str(entry.get("mode", "off")))
            iid = sanitize_terminal_text(snap.instance.instance_id)
            rows_data.append((ts_str, Text(hostname), status_cell, Text(mode), Text(iid)))
            new_sig.append((ts_val, hostname, action, mode, iid))

        empty.add_class("hidden")
        table.remove_class("hidden")
        if new_sig == self._last_render_sig:
            return

        table.clear(columns=False)
        for row_vals in rows_data:
            table.add_row(*row_vals)
        if prev_row is not None and 0 <= prev_row < len(self.entries):
            table.move_cursor(row=prev_row, animate=False, scroll=False)
        if prev_scroll_y > 0 or prev_scroll_x > 0:
            dsx, dsy = prev_scroll_x, prev_scroll_y
            table.scroll_to(x=dsx, y=dsy, animate=False, immediate=True, force=True)
            self.call_after_refresh(
                lambda: table.scroll_to(x=dsx, y=dsy, animate=False, immediate=True, force=True)
            )
        self._last_render_sig = new_sig
