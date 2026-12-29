"""Modal dialogs for the bui Compartment Manager TUI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rich.text import Text
from textual import events, on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Label, OptionList, Select, Static
from textual.widgets.option_list import Option

from bui.core.compartments import (
    COMPARTMENT_COLORS,
    Compartment,
    CompartmentValidationError,
    slugify_compartment_name,
    validate_compartment_name,
)
from bui.manager.launch_suggest import (
    LaunchSuggestion,
    collect_compartment_suggestions,
    collect_host_suggestions,
    filter_launch_suggestions,
)


class ConfirmActionModal(ModalScreen[bool]):
    """Confirmation dialog for destructive compartment actions (Kill, Reset, Destroy)."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(
        self,
        title: str,
        message: str,
        *,
        confirm_label: str = "Confirm",
        confirm_variant: str = "error",
    ) -> None:
        super().__init__()
        self._title = title
        self._message = message
        self._confirm_label = confirm_label
        self._confirm_variant = confirm_variant

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal", id="confirm-modal"):
            yield Label(self._title, classes="modal-title", id="confirm-title", markup=False)
            yield Static(self._message, id="confirm-message", markup=False)
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="confirm-cancel-btn", variant="default")
                yield Button(
                    self._confirm_label,
                    id="confirm-ok-btn",
                    variant=self._confirm_variant,
                )

    def action_cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#confirm-cancel-btn")
    def on_cancel(self, _event: Button.Pressed) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#confirm-ok-btn")
    def on_confirm(self, _event: Button.Pressed) -> None:
        self.dismiss(True)


class NewCompartmentModal(ModalScreen[dict[str, Any] | None]):
    """Interactive modal for creating a new compartment."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, available_policies: list[str] | None = None) -> None:
        super().__init__()
        policies = list(available_policies or [])
        if not policies:
            policies = ["untrusted"]
        self._policies = policies

    def compose(self) -> ComposeResult:
        policy_options = [(p, p) for p in self._policies]
        color_options = [(c, c) for c in COMPARTMENT_COLORS]

        with Vertical(classes="manager-modal", id="new-compartment-modal"):
            yield Label("New Compartment", classes="modal-title")

            with VerticalScroll(classes="modal-scroll", id="new-comp-scroll"):
                yield Label("Name:", classes="modal-label-first")
                yield Input(placeholder="e.g., antigravity, work-agents, chrome-untrusted", id="new-comp-name")
                yield Static("", classes="modal-hint hidden", id="new-comp-name-hint")

                with Horizontal(classes="modal-two-col"):
                    with Vertical(classes="modal-col"):
                        yield Label("Base Policy:", classes="modal-label")
                        yield Select(policy_options, value=self._policies[0], allow_blank=False, id="new-comp-policy")
                    with Vertical(classes="modal-col"):
                        yield Label("Color Tag:", classes="modal-label")
                        yield Select(color_options, value="blue", allow_blank=False, id="new-comp-color")

                yield Checkbox("Disposable (tmpfs home, wiped on exit)", value=False, id="new-comp-disposable")
                yield Checkbox(
                    "Compact shell heading (hide bwrap/pasta commands)",
                    value=False,
                    id="new-comp-compact-header",
                )

                yield Label("Initial host mount (optional):", classes="modal-label")
                with Horizontal(classes="modal-mount-row"):
                    yield Input(placeholder="/path/to/project (optional)", id="new-comp-mount")
                    yield Checkbox("Read-write", value=False, id="new-comp-mount-rw")

                yield Label("Description (optional):", classes="modal-label")
                yield Input(placeholder="Short description", id="new-comp-desc")

            yield Static("", classes="modal-error hidden", id="new-comp-error")

            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="new-comp-cancel-btn", variant="default")
                yield Button("Create", id="new-comp-create-btn", variant="success")

    def _fit_scroll_height(self) -> None:
        # Reserve space for modal border/padding (4), title (2), buttons (4), and error (2)
        available = max(6, int(self.app.size.height * 0.90) - 11)
        self.query_one("#new-comp-scroll", VerticalScroll).styles.max_height = available
        if self.app.size.width < 72:
            self.add_class("narrow")
        else:
            self.remove_class("narrow")

    def on_mount(self) -> None:
        self._fit_scroll_height()
        self.query_one("#new-comp-name", Input).focus()

    def on_resize(self) -> None:
        self._fit_scroll_height()

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#new-comp-cancel-btn")
    def on_cancel(self, _event: Button.Pressed) -> None:
        self.dismiss(None)

    @on(Input.Changed, "#new-comp-name")
    def on_name_changed(self, event: Input.Changed) -> None:
        raw = event.value.strip()
        slug = slugify_compartment_name(event.value)
        hint_label = self.query_one("#new-comp-name-hint", Static)
        if raw and slug and slug != raw:
            hint_label.update(Text(f"Will be saved as: {slug}"))
            hint_label.remove_class("hidden")
        else:
            hint_label.update("")
            hint_label.add_class("hidden")
        error_label = self.query_one("#new-comp-error", Static)
        error_label.update("")
        error_label.add_class("hidden")

    def _submit(self) -> None:
        raw_name = self.query_one("#new-comp-name", Input).value.strip()
        name = slugify_compartment_name(raw_name) if raw_name else raw_name
        error_label = self.query_one("#new-comp-error", Static)
        try:
            validate_compartment_name(name)
        except CompartmentValidationError as e:
            error_label.remove_class("hidden")
            error_label.update(str(e))
            return

        policy_val = self.query_one("#new-comp-policy", Select).value
        color_val = self.query_one("#new-comp-color", Select).value
        disposable = self.query_one("#new-comp-disposable", Checkbox).value
        compact_header = self.query_one("#new-comp-compact-header", Checkbox).value
        mount_str = self.query_one("#new-comp-mount", Input).value.strip()
        mount_rw = self.query_one("#new-comp-mount-rw", Checkbox).value
        description = self.query_one("#new-comp-desc", Input).value.strip()

        bound_dirs: list[tuple[Path, bool]] = []
        if mount_str:
            bound_dirs.append((Path(mount_str).expanduser().resolve(), not mount_rw))

        self.dismiss({
            "name": name,
            "policy": str(policy_val),
            "color": str(color_val),
            "disposable": bool(disposable),
            "compact_header": bool(compact_header),
            "bound_dirs": bound_dirs,
            "description": description,
        })

    @on(Button.Pressed, "#new-comp-create-btn")
    def on_create(self, _event: Button.Pressed) -> None:
        self._submit()

    @on(Input.Submitted, "#new-comp-name")
    def on_name_submitted(self, _event: Input.Submitted) -> None:
        self._submit()


class CloneCompartmentModal(ModalScreen[dict[str, Any] | None]):
    """Modal for cloning an existing compartment."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, source_name: str) -> None:
        super().__init__()
        self._source_name = source_name

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal", id="clone-compartment-modal"):
            yield Label(f"Clone Compartment '{self._source_name}'", classes="modal-title")
            yield Label("New compartment name:", classes="modal-label")
            yield Input(value=f"{self._source_name}-copy", id="clone-dst-name")
            yield Static("", classes="modal-hint hidden", id="clone-dst-name-hint")
            yield Checkbox("Copy persistent home directory contents", value=True, id="clone-copy-home")
            yield Static("", classes="modal-error", id="clone-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="clone-cancel-btn", variant="default")
                yield Button("Clone", id="clone-ok-btn", variant="success")

    def on_mount(self) -> None:
        self.query_one("#clone-dst-name", Input).focus()

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#clone-cancel-btn")
    def on_cancel(self, _event: Button.Pressed) -> None:
        self.dismiss(None)

    @on(Input.Changed, "#clone-dst-name")
    def on_dst_changed(self, event: Input.Changed) -> None:
        raw = event.value.strip()
        slug = slugify_compartment_name(event.value)
        hint_label = self.query_one("#clone-dst-name-hint", Static)
        if raw and slug and slug != raw:
            hint_label.update(Text(f"Will be saved as: {slug}"))
            hint_label.remove_class("hidden")
        else:
            hint_label.update("")
            hint_label.add_class("hidden")
        self.query_one("#clone-error", Static).update("")

    def _submit(self) -> None:
        raw_dst = self.query_one("#clone-dst-name", Input).value.strip()
        dst_name = slugify_compartment_name(raw_dst) if raw_dst else raw_dst
        try:
            validate_compartment_name(dst_name)
        except CompartmentValidationError as e:
            self.query_one("#clone-error", Static).update(str(e))
            return
        copy_home = self.query_one("#clone-copy-home", Checkbox).value
        self.dismiss({"dst": dst_name, "copy_home": bool(copy_home)})

    @on(Button.Pressed, "#clone-ok-btn")
    def on_clone(self, _event: Button.Pressed) -> None:
        self._submit()

    @on(Input.Submitted, "#clone-dst-name")
    def on_dst_submitted(self, _event: Input.Submitted) -> None:
        self._submit()


_SOURCE_BADGES: dict[str, tuple[str, str]] = {
    "compartment": ("app", "bold #22C55E"),
    "home": ("home", "bold cyan"),
    "desktop": ("desktop", "bold #60A5FA"),
    "path": ("cli", "dim"),
}


class LaunchCommandModal(ModalScreen[dict[str, Any] | None]):
    """Modal for launching a command or `.desktop` app inside a compartment with fuzzy autosuggest."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(
        self,
        compartment_name: str,
        *,
        compartment: Compartment | None = None,
        base_dir: Path | None = None,
        applications_dir: Path | None = None,
        bin_dir: Path | None = None,
        host_desktop_dirs: list[Path] | tuple[Path, ...] | None = None,
        path_env: str | None = None,
    ) -> None:
        super().__init__()
        self._compartment_name = compartment_name
        self._compartment = compartment
        self._base_dir = base_dir
        self._applications_dir = applications_dir
        self._bin_dir = bin_dir
        self._host_desktop_dirs = host_desktop_dirs
        self._path_env = path_env

        self._local_suggestions: list[LaunchSuggestion] = []
        self._host_suggestions: list[LaunchSuggestion] = []
        self._filtered: list[LaunchSuggestion] = []
        self._host_loaded: bool = False
        self._navigated_suggestion: bool = False
        self._user_toggled_detach: bool = False
        self._suppress_detach_tracking: bool = False

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal launch-modal", id="launch-command-modal"):
            yield Label(f"Launch in '{self._compartment_name}'", classes="modal-title")
            yield Label("Command or application name:", classes="modal-label")
            yield Input(
                placeholder="Type command or app name (↑/↓ select, Tab fill, Enter launch)...",
                id="launch-cmd-input",
            )
            yield OptionList(id="launch-suggestions")
            yield Static("Loading applications...", id="launch-suggest-hint")
            with Horizontal(classes="launch-checks-row"):
                yield Checkbox("Detach", value=True, id="launch-detach")
                yield Checkbox("Bind CWD", value=False, id="launch-bind-cwd")
                yield Checkbox("No secrets", value=False, id="launch-no-secrets")
            yield Input(
                placeholder="Optional secrets (--secret KEY, comma/space-separated)...",
                id="launch-secrets-input",
            )
            yield Static("", classes="modal-error", id="launch-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="launch-cancel-btn", variant="default")
                yield Button("Launch", id="launch-ok-btn", variant="primary")

    def on_mount(self) -> None:
        self._local_suggestions = collect_compartment_suggestions(
            self._compartment,
            base_dir=self._base_dir,
            applications_dir=self._applications_dir,
            bin_dir=self._bin_dir,
        )
        self._rebuild_suggestions("")
        self.query_one("#launch-cmd-input", Input).focus()
        self._load_host_suggestions_bg()

    @work(thread=True, exclusive=True, group="launch-suggest-load")
    def _load_host_suggestions_bg(self) -> None:
        host_items = collect_host_suggestions(
            host_desktop_dirs=self._host_desktop_dirs,
            path_env=self._path_env,
        )
        self.app.call_from_thread(self._apply_host_suggestions, host_items)

    def _apply_host_suggestions(self, host_items: list[LaunchSuggestion]) -> None:
        if not self.is_mounted:
            return
        self._host_suggestions = host_items
        self._host_loaded = True
        cur_query = self.query_one("#launch-cmd-input", Input).value
        self._rebuild_suggestions(cur_query)

    def _all_suggestions(self) -> list[LaunchSuggestion]:
        return [*self._local_suggestions, *self._host_suggestions]

    def _format_suggestion(self, item: LaunchSuggestion) -> Text:
        tag, style = _SOURCE_BADGES.get(item.source, (item.source, "dim"))
        t = Text()
        t.append(f"[{tag:<7}] ", style=style)
        t.append(item.label, style="bold")
        if item.command != item.label:
            cmd_preview = item.command if len(item.command) <= 36 else item.command[:33] + "..."
            t.append(f"  ({cmd_preview})", style="cyan")
        if item.detail and item.detail != item.command:
            detail_preview = item.detail if len(item.detail) <= 34 else item.detail[:31] + "..."
            t.append(f"  — {detail_preview}", style="dim")
        return t

    def _rebuild_suggestions(self, query: str) -> None:
        self._filtered = filter_launch_suggestions(self._all_suggestions(), query)
        opt_list = self.query_one("#launch-suggestions", OptionList)
        opt_list.clear_options()
        for idx, item in enumerate(self._filtered):
            opt_list.add_option(Option(self._format_suggestion(item), id=str(idx)))
        if self._filtered:
            opt_list.highlighted = 0

        hint = self.query_one("#launch-suggest-hint", Static)
        if not self._host_loaded:
            hint.update(f"{len(self._filtered)} suggestion(s) • loading host apps...")
        elif self._filtered:
            hint.update(
                f"{len(self._filtered)} suggestion(s) • ↑/↓ select • Tab fill command • Enter launch"
            )
        else:
            hint.update("No matching apps — press Enter to run custom command verbatim")

    def _highlighted_suggestion(self) -> LaunchSuggestion | None:
        if not self._filtered:
            return None
        opt_list = self.query_one("#launch-suggestions", OptionList)
        idx = opt_list.highlighted
        if idx is None or idx < 0 or idx >= len(self._filtered):
            return self._filtered[0]
        return self._filtered[idx]

    def _apply_suggestion_to_input(self, item: LaunchSuggestion) -> None:
        cmd_input = self.query_one("#launch-cmd-input", Input)
        cmd_input.value = item.command
        cmd_input.cursor_position = len(item.command)
        self._navigated_suggestion = False
        if not self._user_toggled_detach:
            self._suppress_detach_tracking = True
            try:
                self.query_one("#launch-detach", Checkbox).value = not item.terminal
            finally:
                self._suppress_detach_tracking = False
        cmd_input.focus()

    @on(Checkbox.Changed, "#launch-detach")
    def _on_detach_changed(self) -> None:
        if not self._suppress_detach_tracking:
            self._user_toggled_detach = True

    @on(Input.Changed, "#launch-cmd-input")
    def _on_input_changed(self, event: Input.Changed) -> None:
        self._navigated_suggestion = False
        self._rebuild_suggestions(event.value)

    @on(OptionList.OptionSelected, "#launch-suggestions")
    def _on_suggestion_selected(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        try:
            idx = int(event.option.id or "")
        except ValueError:
            return
        if 0 <= idx < len(self._filtered):
            self._apply_suggestion_to_input(self._filtered[idx])

    def on_key(self, event: events.Key) -> None:
        cmd_input = self.query_one("#launch-cmd-input", Input)
        if not cmd_input.has_focus:
            return
        if not self._filtered:
            return
        opt_list = self.query_one("#launch-suggestions", OptionList)
        if event.key == "down":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted if opt_list.highlighted is not None else -1
            opt_list.highlighted = min(cur + 1, len(self._filtered) - 1)
            self._navigated_suggestion = True
        elif event.key == "up":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted if opt_list.highlighted is not None else 0
            opt_list.highlighted = max(cur - 1, 0)
            self._navigated_suggestion = True
        elif event.key == "tab":
            item = self._highlighted_suggestion()
            if item is not None:
                event.stop()
                event.prevent_default()
                self._apply_suggestion_to_input(item)

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#launch-cancel-btn")
    def on_cancel(self, _event: Button.Pressed) -> None:
        self.dismiss(None)

    def _submit(self) -> None:
        cmd_text = self.query_one("#launch-cmd-input", Input).value.strip()
        highlighted = self._highlighted_suggestion()
        detach_box = self.query_one("#launch-detach", Checkbox)
        detach = bool(detach_box.value)

        chosen_item: LaunchSuggestion | None = None
        if highlighted is not None:
            if self._navigated_suggestion or not cmd_text:
                chosen_item = highlighted
            elif highlighted.label.lower() == cmd_text.lower() and highlighted.command != cmd_text:
                chosen_item = highlighted

        if chosen_item is not None:
            cmd_text = chosen_item.command
            if not self._user_toggled_detach:
                detach = not chosen_item.terminal

        if not cmd_text:
            self.query_one("#launch-error", Static).update("Enter a command to launch.")
            return

        bind_cwd = bool(self.query_one("#launch-bind-cwd", Checkbox).value)
        no_secrets = bool(self.query_one("#launch-no-secrets", Checkbox).value)
        raw_secrets = self.query_one("#launch-secrets-input", Input).value.strip()
        secret_names = [
            tok.strip()
            for tok in raw_secrets.replace(",", " ").split()
            if tok.strip()
        ]
        if no_secrets and secret_names:
            self.query_one("#launch-error", Static).update(
                "Cannot combine --no-secrets with specific secret keys."
            )
            return
        self.dismiss({
            "command": cmd_text,
            "detach": detach,
            "bind_cwd": bind_cwd,
            "no_secrets": no_secrets,
            "secret_names": secret_names,
        })

    @on(Button.Pressed, "#launch-ok-btn")
    def on_launch(self, _event: Button.Pressed) -> None:
        self._submit()

    @on(Input.Submitted, "#launch-cmd-input")
    def on_cmd_submitted(self, _event: Input.Submitted) -> None:
        self._submit()
