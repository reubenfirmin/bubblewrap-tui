"""Apps & Launchers tab widget for CompartmentInspectorScreen."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Static

from bui.core.desktop import (
    DesktopEntryError,
    DesktopEntryInfo,
    ShimError,
    add_desktop_entry,
    add_shim,
    list_managed_desktop_entries,
    list_shims,
    remove_desktop_entry,
    remove_shim,
)
from bui.core.fileutils import sanitize_terminal_text
from bui.manager.inspector_modals import AddShimModal, SandboxAppPickerModal
from bui.manager.services import ManagerContext
from bui.manager.tabs.messages import InspectorStatus, RefreshRequested

if TYPE_CHECKING:
    from bui.manager.app import CompartmentManagerApp


class AppsTab(Vertical):
    """Self-contained tab managing sandboxed .desktop entries and CLI shims."""

    def __init__(self, compartment_name: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self.compartment_name = compartment_name
        self.launcher_rows: list[tuple[str, str]] = []

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

    @property
    def ctx(self) -> ManagerContext:
        return ManagerContext.from_app(self.manager_app)

    def compose(self) -> ComposeResult:
        yield DataTable(id="launchers-table", cursor_type="row", zebra_stripes=True)
        yield Static("No launchers configured yet.", id="launchers-empty", classes="hidden")
        with Horizontal(classes="inspector-actions"):
            yield Button("Sandbox an App", id="btn-sandbox-app", variant="success")
            yield Button("Add CLI Shim", id="btn-add-shim", variant="primary")
            yield Button("Remove Selected", id="btn-remove-launcher", variant="error")

    def on_mount(self) -> None:
        self.query_one("#launchers-table", DataTable).add_columns("Type", "ID / Name", "Target / Label")

    def render_launchers(self) -> None:
        table = self.query_one("#launchers-table", DataTable)
        empty = self.query_one("#launchers-empty", Static)
        table.clear(columns=False)
        self.launcher_rows = []

        for item in list_managed_desktop_entries(
            compartment=self.compartment_name,
            applications_dir=self.ctx.applications_dir,
        ):
            self.launcher_rows.append(("desktop", item.entry_id))
            table.add_row(
                Text(".desktop"),
                Text(sanitize_terminal_text(item.entry_id)),
                Text(sanitize_terminal_text(item.name)),
            )

        for shim in list_shims(
            compartment=self.compartment_name,
            bin_dir=self.ctx.bin_dir,
        ):
            self.launcher_rows.append(("shim", shim.name))
            table.add_row(
                Text("CLI shim"),
                Text(sanitize_terminal_text(shim.name)),
                Text(sanitize_terminal_text(shim.target_binary)),
            )

        if self.launcher_rows:
            empty.add_class("hidden")
            table.remove_class("hidden")
        else:
            table.add_class("hidden")
            empty.remove_class("hidden")

    @on(Button.Pressed, "#btn-sandbox-app")
    def _on_sandbox_app(self) -> None:
        search_dirs = self.ctx.host_desktop_dirs

        def _on_picked(entry: DesktopEntryInfo | None) -> None:
            if entry is None:
                return
            try:
                created = add_desktop_entry(
                    self.compartment_name,
                    str(entry.path),
                    base_dir=self.ctx.base_dir,
                    applications_dir=self.ctx.applications_dir,
                    icons_dir=self.ctx.icons_dir,
                    search_dirs=search_dirs,
                )
                self.post_message(RefreshRequested(recalc_usage=False))
                self.post_message(InspectorStatus(f"Created .desktop launcher: {created.name}"))
            except DesktopEntryError as e:
                self.post_message(InspectorStatus(f"Error: {e}"))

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
                    base_dir=self.ctx.base_dir,
                    bin_dir=self.ctx.bin_dir,
                )
                self.post_message(RefreshRequested(recalc_usage=False))
                self.post_message(InspectorStatus(f"Created CLI shim: {shim.name}"))
            except ShimError as e:
                self.post_message(InspectorStatus(f"Error: {e}"))

        self.app.push_screen(AddShimModal(), _on_result)

    @on(Button.Pressed, "#btn-remove-launcher")
    def _on_remove_launcher(self) -> None:
        if not self.launcher_rows:
            self.post_message(InspectorStatus("No launcher selected"))
            return
        table = self.query_one("#launchers-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self.launcher_rows):
            idx = 0
        kind, item_id = self.launcher_rows[idx]
        try:
            if kind == "desktop":
                remove_desktop_entry(
                    item_id,
                    expected_compartment=self.compartment_name,
                    base_dir=self.ctx.base_dir,
                    applications_dir=self.ctx.applications_dir,
                    icons_dir=self.ctx.icons_dir,
                )
            else:
                remove_shim(
                    item_id,
                    expected_compartment=self.compartment_name,
                    base_dir=self.ctx.base_dir,
                    bin_dir=self.ctx.bin_dir,
                )
            self.post_message(RefreshRequested(recalc_usage=False))
            self.post_message(InspectorStatus(f"Removed {kind} launcher '{item_id}'"))
        except (DesktopEntryError, ShimError) as e:
            self.post_message(InspectorStatus(f"Error: {e}"))
