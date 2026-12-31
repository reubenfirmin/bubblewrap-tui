"""Storage & Mounts tab widget for CompartmentInspectorScreen."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Static

from bui.core.compartments import (
    Compartment,
    CompartmentError,
    reset_compartment,
    update_compartment,
)
from bui.core.fileutils import dir_usage, sanitize_terminal_text
from bui.core.model.bound_directory import BoundDirectory
from bui.core.runtime import format_bytes
from bui.manager.inspector_modals import AddMountModal
from bui.manager.modals import ConfirmActionModal
from bui.manager.services import ManagerContext
from bui.manager.tabs.messages import (
    CompartmentUpdated,
    InspectorStatus,
    RefreshRequested,
    RestartRequired,
)

if TYPE_CHECKING:
    from pathlib import Path
    from bui.manager.app import CompartmentManagerApp


class StorageTab(Vertical):
    """Self-contained Storage & Mounts tab with async $HOME usage computation."""

    def __init__(self, compartment_name: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self.compartment_name = compartment_name
        self._compartment: Compartment | None = None
        self._cached_usage: tuple[int, int] | None = None

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

    @property
    def ctx(self) -> ManagerContext:
        return ManagerContext.from_app(self.manager_app)

    def compose(self) -> ComposeResult:
        yield Static("", id="home-usage")
        yield DataTable(id="mounts-table", cursor_type="row", zebra_stripes=True)
        with Horizontal(classes="inspector-actions"):
            yield Button("Add Mount", id="btn-add-mount", variant="success")
            yield Button("Remove Mount", id="btn-remove-mount", variant="error")
            yield Button("Reset Home", id="btn-inspector-reset", variant="warning")

    def on_mount(self) -> None:
        self.query_one("#mounts-table", DataTable).add_columns("Mode", "Host Path")

    @work(thread=True, exclusive=True, group="inspector-home-usage")
    def _compute_home_usage_bg(self, home_dir: Path) -> None:
        usage = dir_usage(home_dir)
        self.app.call_from_thread(self._apply_home_usage, usage)

    def _apply_home_usage(self, usage: tuple[int, int]) -> None:
        if not self.is_mounted:
            return
        self._cached_usage = usage
        self._render_widgets(calculating=False)

    def render_storage(self, compartment: Compartment | None, *, recalc_usage: bool = False) -> None:
        self._compartment = compartment
        if compartment is None:
            return
        if compartment.disposable:
            self._cached_usage = None
            self._render_widgets(calculating=False)
            return

        if recalc_usage or self._cached_usage is None:
            if self.ctx.refresh_interval > 0:
                self._render_widgets(calculating=True)
                self._compute_home_usage_bg(compartment.get_home_dir(self.ctx.base_dir))
                return
            self._cached_usage = dir_usage(compartment.get_home_dir(self.ctx.base_dir))

        self._render_widgets(calculating=False)

    def _render_widgets(self, *, calculating: bool) -> None:
        comp = self._compartment
        if comp is None:
            return
        usage_widget = self.query_one("#home-usage", Static)
        if comp.disposable:
            usage_widget.update(Text("Home directory: Disposable (tmpfs in RAM — wiped on exit)"))
        else:
            home_dir = comp.get_home_dir(self.ctx.base_dir)
            safe_home = sanitize_terminal_text(str(home_dir))
            if calculating and self._cached_usage is None:
                usage_widget.update(Text(f"Persistent home: {safe_home}   (calculating...)"))
            else:
                total_bytes, file_count = (
                    self._cached_usage if self._cached_usage is not None else dir_usage(home_dir)
                )
                usage_widget.update(
                    Text(
                        f"Persistent home: {safe_home}   ({format_bytes(total_bytes)}, {file_count} file(s))"
                    )
                )

        table = self.query_one("#mounts-table", DataTable)
        table.clear(columns=False)
        for bd in comp.bound_dirs:
            mode = "dev" if bd.device else ("ro" if bd.readonly else "rw")
            table.add_row(Text(mode), Text(sanitize_terminal_text(str(bd.path))))

    @on(Button.Pressed, "#btn-add-mount")
    def _on_add_mount(self) -> None:
        def _on_result(bd: BoundDirectory | None) -> None:
            if bd is None or self._compartment is None:
                return
            from bui.core.profiles import check_protected_bind_path

            blocked = check_protected_bind_path(bd.path, bd.dest)
            if blocked:
                self.post_message(InspectorStatus(blocked))
                return
            expected_media_id = self._compartment.media_id

            def _add_mount(fresh: Compartment) -> None:
                fresh.bound_dirs.append(bd)

            try:
                updated = update_compartment(
                    self.compartment_name,
                    _add_mount,
                    base_dir=self.ctx.base_dir,
                    expected_media_id=expected_media_id,
                )
            except CompartmentError as e:
                self.post_message(InspectorStatus(f"Error: {e}"))
                return
            self._compartment = updated
            self.render_storage(updated, recalc_usage=False)
            self.post_message(CompartmentUpdated(recalc_usage=False))
            self.post_message(RestartRequired())
            self.post_message(InspectorStatus(f"Added mount: {bd}"))

        self.app.push_screen(AddMountModal(), _on_result)

    @on(Button.Pressed, "#btn-remove-mount")
    def _on_remove_mount(self) -> None:
        if self._compartment is None or not self._compartment.bound_dirs:
            self.post_message(InspectorStatus("No mount selected"))
            return
        table = self.query_one("#mounts-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self._compartment.bound_dirs):
            idx = 0
        expected_media_id = self._compartment.media_id
        target = self._compartment.bound_dirs[idx]
        target_key = (target.path, target.readonly, target.device)

        def _remove_mount(fresh: Compartment) -> None:
            match_idx: int | None = None
            if idx < len(fresh.bound_dirs):
                cand = fresh.bound_dirs[idx]
                if (cand.path, cand.readonly, cand.device) == target_key:
                    match_idx = idx
            if match_idx is None:
                for i, cand in enumerate(fresh.bound_dirs):
                    if (cand.path, cand.readonly, cand.device) == target_key:
                        match_idx = i
                        break
            if match_idx is None:
                raise CompartmentError(
                    f"Mount '{target.path}' is no longer present on disk — refresh Inspector"
                )
            fresh.bound_dirs.pop(match_idx)

        try:
            updated = update_compartment(
                self.compartment_name,
                _remove_mount,
                base_dir=self.ctx.base_dir,
                expected_media_id=expected_media_id,
            )
        except CompartmentError as e:
            self.post_message(InspectorStatus(f"Error: {e}"))
            return
        self._compartment = updated
        self.render_storage(updated, recalc_usage=False)
        self.post_message(CompartmentUpdated(recalc_usage=False))
        self.post_message(RestartRequired())
        self.post_message(InspectorStatus(f"Removed mount: {target}"))

    @on(Button.Pressed, "#btn-inspector-reset")
    def _on_reset_home(self) -> None:
        def _on_confirm(confirmed: bool) -> None:
            if not confirmed:
                return
            try:
                reset_compartment(
                    self.compartment_name,
                    base_dir=self.ctx.base_dir,
                    running_dir=self.ctx.running_dir,
                )
                self._cached_usage = None
                self.post_message(RefreshRequested(recalc_usage=True))
                self.post_message(InspectorStatus(f"Reset home directory for '{self.compartment_name}'"))
            except CompartmentError as e:
                self.post_message(InspectorStatus(f"Error: {e}"))

        self.app.push_screen(
            ConfirmActionModal(
                f"Reset home for '{self.compartment_name}'?",
                "Permanently wipe all files in the compartment's persistent home directory?",
                confirm_label="Reset Home",
                confirm_variant="warning",
            ),
            _on_confirm,
        )
