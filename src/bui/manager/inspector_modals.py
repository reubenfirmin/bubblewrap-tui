"""Modal dialogs used by CompartmentInspectorScreen."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, DataTable, Input, Label, Static

from bui.core.desktop import DesktopEntryInfo, discover_host_desktop_entries
from bui.core.model.bound_directory import BoundDirectory
from bui.core.profiles import Profile, ProfileError
from bui.tui.controller.sync import ConfigSyncManager
from bui.tui.ui.tabs.sandbox import compose_sandbox_tab
from bui.tui.ui.widgets import DevModeCard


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


class SetSecretModal(ModalScreen[dict[str, Any] | None]):
    """Modal for adding or updating a masked per-compartment secret."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal", id="set-secret-modal"):
            yield Label("Add / Update Compartment Secret", classes="modal-title")
            yield Label("Variable name:", classes="modal-label")
            yield Input(placeholder="e.g., GH_TOKEN, ANTHROPIC_API_KEY", id="secret-key-input")
            yield Label("Secret value:", classes="modal-label")
            with Horizontal(id="secret-value-row"):
                yield Input(placeholder="Paste token / API key...", password=True, id="secret-value-input")
                yield Button("👁", id="secret-reveal-btn", variant="default")
            yield Checkbox(
                "Import value from host environment variable ($KEY)",
                value=False,
                id="secret-from-env-checkbox",
            )
            yield Static("", classes="modal-error", id="secret-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="secret-cancel-btn", variant="default")
                yield Button("Save Secret", id="secret-ok-btn", variant="success")

    def on_mount(self) -> None:
        self.query_one("#secret-key-input", Input).focus()

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#secret-reveal-btn")
    def on_toggle_reveal(self) -> None:
        val_input = self.query_one("#secret-value-input", Input)
        val_input.password = not val_input.password
        btn = self.query_one("#secret-reveal-btn", Button)
        btn.label = "Hide" if not val_input.password else "👁"

    @on(Button.Pressed, "#secret-cancel-btn")
    def on_cancel(self) -> None:
        self.dismiss(None)

    def _submit(self) -> None:
        from bui.core.compartments import CompartmentValidationError, validate_secret_key

        raw_key = self.query_one("#secret-key-input", Input).value.strip()
        try:
            key = validate_secret_key(raw_key)
        except CompartmentValidationError as e:
            self.query_one("#secret-error", Static).update(str(e))
            return

        from_env = bool(self.query_one("#secret-from-env-checkbox", Checkbox).value)
        value = self.query_one("#secret-value-input", Input).value
        if not from_env and not value:
            self.query_one("#secret-error", Static).update(
                "Enter a secret value or check 'Import value from host environment'."
            )
            return

        self.dismiss({"key": key, "value": value, "from_env": from_env})

    @on(Button.Pressed, "#secret-ok-btn")
    def on_ok(self) -> None:
        self._submit()

    @on(Input.Submitted, "#secret-value-input")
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
