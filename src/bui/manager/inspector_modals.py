"""Modal dialogs used by CompartmentInspectorScreen."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rich.text import Text
from textual import events, on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Checkbox, DataTable, Input, Label, OptionList, Select, Static
from textual.widgets.option_list import Option

from bui import BUI_VERSION
from bui.core.desktop import DesktopEntryInfo, discover_host_desktop_entries
from bui.core.fileutils import sanitize_terminal_text
from bui.core.model.bound_directory import BoundDirectory
from bui.core.net import ExposePortSpec, validate_port
from bui.core.profiles import Profile, ProfileError, check_protected_bind_path
from bui.manager.base_modal import BaseFormModal
from bui.manager.path_suggest import (
    DEFAULT_PATH_SUGGEST_DEBOUNCE,
    PathSuggestController,
    PathSuggestion,
    format_path_suggestion,
)
from bui.tui.ui import EditorStatus, ProfileEditorTabs


class SandboxAppPickerModal(BaseFormModal[DesktopEntryInfo | None]):
    """Searchable picker over host ``.desktop`` applications to sandbox in a compartment."""

    cancel_button_id = "app-picker-cancel-btn"
    submit_button_id = "app-picker-add-btn"
    error_widget_id = "app-picker-error"
    initial_focus_id = "app-search-input"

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
            yield Label(
                f"Sandbox an App into '{sanitize_terminal_text(self._compartment_name)}'",
                classes="modal-title",
                markup=False,
            )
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
        super().on_mount()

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
            table.add_row(
                Text(sanitize_terminal_text(entry.name)),
                Text(sanitize_terminal_text(entry.desktop_id)),
                Text(sanitize_terminal_text(entry.comment)[:40]),
                key=entry.desktop_id,
            )
        if self._filtered:
            table.move_cursor(row=0)

    @on(Input.Changed, "#app-search-input")
    def on_search_changed(self, event: Input.Changed) -> None:
        self._populate(event.value)

    def _submit(self) -> None:
        if not self._filtered:
            self.show_error("No matching application selected.")
            return
        table = self.query_one("#host-apps-table", DataTable)
        idx = table.cursor_row
        if idx is None or idx < 0 or idx >= len(self._filtered):
            idx = 0
        self.dismiss(self._filtered[idx])

    @on(DataTable.RowSelected, "#host-apps-table")
    def on_row_selected(self) -> None:
        self._submit()


class AddMountModal(BaseFormModal[BoundDirectory | None]):
    """Modal for adding a host directory/file bind mount with live path autosuggest (#212)."""

    cancel_button_id = "mount-cancel-btn"
    submit_button_id = "mount-ok-btn"
    error_widget_id = "mount-error"
    initial_focus_id = "mount-path-input"

    def __init__(
        self,
        *,
        home_dir: Path | None = None,
        debounce_seconds: float = DEFAULT_PATH_SUGGEST_DEBOUNCE,
    ) -> None:
        super().__init__()
        self._home_dir = home_dir
        self._suggestions: list[PathSuggestion] = []
        self._navigated: bool = False
        self._path_suggester = PathSuggestController(
            self,
            on_results=self._apply_suggestion_results,
            on_invalidate=self._clear_stale_suggestions,
            home_dir=home_dir,
            debounce_seconds=debounce_seconds,
            skip_empty=False,
        )

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal", id="add-mount-modal"):
            yield Label("Add Host Mount", classes="modal-title")
            yield Label("Host path:", classes="modal-label")
            yield Input(
                placeholder="/home/user/projects/myapp (↑/↓ select, Tab complete)",
                id="mount-path-input",
            )
            yield OptionList(id="mount-path-suggestions")
            yield Static("", id="mount-path-hint")
            yield Checkbox("Read-write (unchecked = read-only)", value=False, id="mount-rw-checkbox")
            yield Static("", classes="modal-error", id="mount-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="mount-cancel-btn", variant="default")
                yield Button("Add Mount", id="mount-ok-btn", variant="success")

    def on_mount(self) -> None:
        self._path_suggester.request("", immediate=True)
        super().on_mount()

    def on_unmount(self) -> None:
        self._path_suggester.cancel()

    def _clear_stale_suggestions(self, _raw_text: str) -> None:
        self._suggestions = []
        self._navigated = False
        if not self.is_mounted:
            return
        self.query_one("#mount-path-suggestions", OptionList).clear_options()
        self.query_one("#mount-path-hint", Static).update("Searching...")

    def _apply_suggestion_results(
        self,
        _raw_text: str,
        suggestions: list[PathSuggestion],
        hint_msg: str | None,
    ) -> None:
        self._suggestions = suggestions
        opt_list = self.query_one("#mount-path-suggestions", OptionList)
        opt_list.clear_options()
        for idx, item in enumerate(suggestions):
            opt_list.add_option(Option(format_path_suggestion(item), id=str(idx)))
        if suggestions:
            opt_list.highlighted = 0

        hint = self.query_one("#mount-path-hint", Static)
        if hint_msg:
            hint.update(Text(sanitize_terminal_text(hint_msg)))
        else:
            hint.update(
                Text(f"{len(suggestions)} match(es) • ↑/↓ select • Tab complete • Enter confirm")
            )

    def _highlighted_suggestion(self) -> PathSuggestion | None:
        if not self._suggestions:
            return None
        opt_list = self.query_one("#mount-path-suggestions", OptionList)
        idx = opt_list.highlighted
        if idx is None or idx < 0 or idx >= len(self._suggestions):
            return self._suggestions[0]
        return self._suggestions[idx]

    def _apply_suggestion(self, item: PathSuggestion) -> None:
        path_input = self.query_one("#mount-path-input", Input)
        path_input.value = item.display_path
        path_input.cursor_position = len(item.display_path)
        path_input.remove_class("input-error")
        self._navigated = False
        self.clear_error()
        self._path_suggester.request(item.display_path, immediate=True)
        path_input.focus()

    @on(Input.Changed, "#mount-path-input")
    def _on_path_changed(self, event: Input.Changed) -> None:
        self._navigated = False
        event.input.remove_class("input-error")
        self.clear_error()
        self._path_suggester.request(event.value)

    @on(OptionList.OptionSelected, "#mount-path-suggestions")
    def _on_suggestion_selected(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        path_input = self.query_one("#mount-path-input", Input)
        if not self._path_suggester.is_current(path_input.value):
            return
        try:
            idx = int(event.option.id or "")
        except ValueError:
            return
        if 0 <= idx < len(self._suggestions):
            self._apply_suggestion(self._suggestions[idx])

    def on_key(self, event: events.Key) -> None:
        path_input = self.query_one("#mount-path-input", Input)
        if (
            not path_input.has_focus
            or not self._suggestions
            or not self._path_suggester.is_current(path_input.value)
        ):
            return
        opt_list = self.query_one("#mount-path-suggestions", OptionList)
        if event.key == "down":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted if opt_list.highlighted is not None else -1
            opt_list.highlighted = min(cur + 1, len(self._suggestions) - 1)
            self._navigated = True
        elif event.key == "up":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted if opt_list.highlighted is not None else 0
            opt_list.highlighted = max(cur - 1, 0)
            self._navigated = True
        elif event.key == "tab":
            item = self._highlighted_suggestion()
            if item is not None:
                event.stop()
                event.prevent_default()
                self._apply_suggestion(item)

    def _submit(self) -> None:
        path_input = self.query_one("#mount-path-input", Input)
        raw = path_input.value.strip()
        if self._navigated and self._path_suggester.is_current(path_input.value):
            chosen = self._highlighted_suggestion()
            if chosen is not None:
                raw = chosen.display_path
        if not raw:
            self.show_error("Enter a host path.")
            return
        if self._home_dir is not None and (raw == "~" or raw.startswith("~/")):
            expanded = self._home_dir if raw == "~" else (self._home_dir / raw[2:])
        else:
            expanded = Path(raw).expanduser()
        resolved = expanded.resolve()
        blocked = check_protected_bind_path(resolved)
        if blocked:
            self.show_error(blocked)
            path_input.add_class("input-error")
            return
        rw = self.query_one("#mount-rw-checkbox", Checkbox).value
        self.dismiss(BoundDirectory(path=resolved, readonly=not rw))

    @on(Input.Submitted, "#mount-path-input")
    def on_submitted(self) -> None:
        self._submit()


class AddShimModal(BaseFormModal[dict[str, Any] | None]):
    """Modal for creating a CLI shim bound to a compartment."""

    cancel_button_id = "shim-cancel-btn"
    submit_button_id = "shim-ok-btn"
    error_widget_id = "shim-error"
    initial_focus_id = "shim-target-input"

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal", id="add-shim-modal"):
            yield Label("Add CLI Shim (~/.local/bin)", classes="modal-title")
            yield Label("Target binary (host path/name or /home/sandbox/...):", classes="modal-label")
            yield Input(placeholder="e.g., pi, /usr/bin/node, /home/sandbox/.deno/bin/deno", id="shim-target-input")
            yield Label("Custom shim name (optional):", classes="modal-label")
            yield Input(placeholder="Defaults to binary name (e.g., pi-work)", id="shim-name-input")
            yield Checkbox("Auto-bind project CWD read-write (skips $HOME & /)", value=True, id="shim-bind-cwd")
            yield Static("", classes="modal-error", id="shim-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="shim-cancel-btn", variant="default")
                yield Button("Create Shim", id="shim-ok-btn", variant="success")

    def _submit(self) -> None:
        target = self.query_one("#shim-target-input", Input).value.strip()
        if not target:
            self.show_error("Enter a target binary path or name.")
            return
        shim_name = self.query_one("#shim-name-input", Input).value.strip() or None
        bind_cwd = self.query_one("#shim-bind-cwd", Checkbox).value
        self.dismiss({"target": target, "shim_name": shim_name, "bind_cwd": bool(bind_cwd)})

    @on(Input.Submitted, "#shim-target-input")
    def on_submitted(self) -> None:
        self._submit()


class SetSecretModal(BaseFormModal[dict[str, Any] | None]):
    """Modal for adding or updating a masked per-compartment secret."""

    cancel_button_id = "secret-cancel-btn"
    submit_button_id = "secret-ok-btn"
    error_widget_id = "secret-error"
    initial_focus_id = "secret-key-input"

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

    @on(Button.Pressed, "#secret-reveal-btn")
    def on_toggle_reveal(self) -> None:
        val_input = self.query_one("#secret-value-input", Input)
        val_input.password = not val_input.password
        btn = self.query_one("#secret-reveal-btn", Button)
        btn.label = "Hide" if not val_input.password else "👁"

    def _submit(self) -> None:
        from bui.core.compartments import CompartmentValidationError, validate_secret_key

        raw_key = self.query_one("#secret-key-input", Input).value.strip()
        try:
            key = validate_secret_key(raw_key)
        except CompartmentValidationError as e:
            self.show_error(str(e))
            return

        from_env = bool(self.query_one("#secret-from-env-checkbox", Checkbox).value)
        value = self.query_one("#secret-value-input", Input).value
        if not from_env and not value:
            self.show_error("Enter a secret value or check 'Import value from host environment'.")
            return

        self.dismiss({"key": key, "value": value, "from_env": from_env})

    @on(Input.Submitted, "#secret-value-input")
    def on_submitted(self) -> None:
        self._submit()


class PolicyEditorModal(BaseFormModal[bool]):
    """Unified full multi-tab profile editor embedded in Compartment Inspector."""

    BINDINGS = [
        ("escape", "cancel", "Cancel"),
        ("ctrl+s", "save", "Save"),
    ]
    cancel_result = False
    cancel_button_id = "policy-editor-cancel-btn"
    submit_button_id = "policy-editor-save-btn"
    error_widget_id = "policy-editor-error"

    def __init__(self, profile_path: Path) -> None:
        super().__init__()
        self._profile_path = profile_path
        self._profile = Profile(profile_path)
        self._config, _warnings = self._profile.load(["/bin/bash"])
        self._initial_secrets_delivery: str = getattr(
            self._config.environment, "secrets_delivery", "all"
        )

    @property
    def editor(self) -> ProfileEditorTabs:
        return self.query_one("#policy-editor-tabs", ProfileEditorTabs)

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal policy-editor-modal", id="policy-editor-modal"):
            yield Label(
                Text(
                    f"Edit Base Policy: {sanitize_terminal_text(self._profile.name)}",
                    no_wrap=True,
                    overflow="ellipsis",
                ),
                classes="modal-title",
            )
            yield ProfileEditorTabs(
                self._config,
                version=BUI_VERSION,
                initial_tab="sandbox-tab",
                id="policy-editor-tabs",
            )
            yield Static("", classes="modal-error hidden", id="policy-editor-error")
            with Horizontal(classes="modal-buttons"):
                yield Static("", id="policy-editor-status")
                yield Button("Cancel", id="policy-editor-cancel-btn", variant="default")
                yield Button("Save Policy", id="policy-editor-save-btn", variant="success")

    def on_mount(self) -> None:
        self.editor.sync_shortcuts_from_bound_dirs()
        self.editor.sync_from_config()
        self.call_after_refresh(self._apply_responsive_layout)

    def _apply_responsive_layout(
        self,
        width: int | None = None,
        height: int | None = None,
    ) -> None:
        if not self.is_mounted:
            return
        w = width if width is not None else self.size.width
        h = height if height is not None else self.size.height
        self.editor.apply_responsive_layout(w, h)

    @on(events.Resize)
    def _on_resize(self, event: events.Resize) -> None:
        self._apply_responsive_layout(event.size.width, event.size.height)

    @on(EditorStatus)
    def _on_editor_status(self, event: EditorStatus) -> None:
        status = self.query_one("#policy-editor-status", Static)
        safe_text = Text(sanitize_terminal_text(event.text))
        if event.is_error:
            status.add_class("status-error")
            status.update(safe_text)
        else:
            status.remove_class("status-error")
            status.update(safe_text)
            self.clear_error(hide=True)

    def _show_error(self, message: str) -> None:
        self.show_error(message)

    def action_save(self) -> None:
        self._submit()

    def on_save(self) -> None:
        self._submit()

    def _save_policy_now(self) -> None:
        try:
            self._profile.save(self._config)
            self.dismiss(True)
        except ProfileError as e:
            self._show_error(str(e))

    def _submit(self) -> None:
        self.editor.sync_to_config()
        error = self.editor.validate_config(for_save=True)
        if error:
            self._show_error(error)
            return
        new_delivery = getattr(self._config.environment, "secrets_delivery", "all")
        if self._initial_secrets_delivery == "explicit" and new_delivery == "all":
            from bui.manager.modals import ConfirmActionModal

            def _on_confirm(confirmed: bool) -> None:
                if confirmed:
                    self._save_policy_now()

            self.app.push_screen(
                ConfirmActionModal(
                    "Expand managed secret delivery?",
                    (
                        f"Policy '{self._profile.name}' will change from explicit secret selection "
                        "(--secret KEY) to delivering ALL stored compartment secrets automatically "
                        "on persistent launches.\n\nProceed with expanded credential access?"
                    ),
                    confirm_label="Allow All Secrets",
                    confirm_variant="warning",
                ),
                _on_confirm,
            )
            return
        self._save_policy_now()


class ExposePortModal(BaseFormModal[dict[str, Any] | None]):
    """Modal for exposing a sandbox TCP port to the host (live and/or persisted)."""

    cancel_button_id = "expose-port-cancel-btn"
    submit_button_id = "expose-port-ok-btn"
    error_widget_id = "expose-port-error"

    def __init__(
        self,
        *,
        sandbox_port: int | None = None,
        host_port: int | None = None,
        sandbox_addr: str = "auto",
        default_bind: str = "127.0.0.1",
        default_persist: bool = False,
        process_hint: str = "",
    ) -> None:
        super().__init__()
        self._sandbox_port = sandbox_port
        self._host_port = host_port if host_port is not None else sandbox_port
        self._sandbox_addr = sandbox_addr
        self._default_bind = default_bind if default_bind in ("127.0.0.1", "::1", "0.0.0.0") else "127.0.0.1"
        self._default_persist = default_persist
        self._process_hint = process_hint

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal", id="expose-port-modal"):
            yield Label("Expose Sandbox Port to Host", classes="modal-title")
            if self._process_hint:
                from bui.core.fileutils import sanitize_terminal_text

                yield Static(
                    Text(f"Target listener: {sanitize_terminal_text(self._process_hint)}"),
                    classes="modal-label",
                    markup=False,
                )
            yield Label("Sandbox TCP port (1-65535):", classes="modal-label")
            yield Input(
                value=str(self._sandbox_port) if self._sandbox_port is not None else "",
                placeholder="e.g., 5173",
                id="expose-sandbox-port-input",
            )
            yield Label("Host TCP port (change to avoid port collision):", classes="modal-label")
            yield Input(
                value=str(self._host_port) if self._host_port is not None else "",
                placeholder="Defaults to same as sandbox port",
                id="expose-host-port-input",
            )
            yield Label("Host bind interface:", classes="modal-label")
            yield Select(
                [
                    ("Localhost only (127.0.0.1)", "127.0.0.1"),
                    ("Localhost IPv6 ([::1])", "::1"),
                    ("All interfaces / LAN (0.0.0.0)", "0.0.0.0"),
                ],
                value=self._default_bind,
                allow_blank=False,
                id="expose-bind-select",
            )
            yield Checkbox(
                "Persist to compartment (keep exposed on future launches)",
                value=self._default_persist,
                id="expose-persist-checkbox",
            )
            yield Static("", classes="modal-error", id="expose-port-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="expose-port-cancel-btn", variant="default")
                yield Button("Expose Port", id="expose-port-ok-btn", variant="success")

    def on_mount(self) -> None:
        if self._sandbox_port is not None:
            self.query_one("#expose-host-port-input", Input).focus()
        else:
            self.query_one("#expose-sandbox-port-input", Input).focus()

    def _submit(self) -> None:
        raw_sport = self.query_one("#expose-sandbox-port-input", Input).value.strip()
        raw_hport = self.query_one("#expose-host-port-input", Input).value.strip() or raw_sport
        bind_addr = str(self.query_one("#expose-bind-select", Select).value)
        persist = bool(self.query_one("#expose-persist-checkbox", Checkbox).value)

        if not validate_port(raw_sport):
            self.show_error("Enter a valid sandbox port (1-65535).")
            return
        if not validate_port(raw_hport):
            self.show_error("Enter a valid host port (1-65535).")
            return

        sandbox_port = int(raw_sport)
        host_port = int(raw_hport)
        try:
            ExposePortSpec(sandbox_port=sandbox_port, host_port=host_port, bind_addr=bind_addr)
        except ValueError as e:
            self.show_error(str(e))
            return

        # If user changed sandbox_port manually, switch sandbox_addr to 'auto'
        saddr = self._sandbox_addr if sandbox_port == self._sandbox_port else "auto"
        self.dismiss({
            "sandbox_port": sandbox_port,
            "host_port": host_port,
            "host_addr": bind_addr,
            "sandbox_addr": saddr,
            "persist": persist,
        })

    @on(Input.Submitted, "#expose-sandbox-port-input")
    @on(Input.Submitted, "#expose-host-port-input")
    def on_submitted(self) -> None:
        self._submit()
