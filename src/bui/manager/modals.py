"""Modal dialogs for the bui Compartment Manager TUI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rich.text import Text
from textual import events, on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Checkbox, Input, Label, OptionList, Select, Static
from textual.widgets.option_list import Option

from bui.core.compartments import (
    COMPARTMENT_COLORS,
    Compartment,
    CompartmentValidationError,
    slugify_compartment_name,
    validate_compartment_name,
)
from bui.core.fileutils import sanitize_terminal_text
from bui.manager.base_modal import BaseFormModal
from bui.manager.launch_suggest import (
    LaunchSuggestion,
    collect_compartment_suggestions,
    collect_host_suggestions,
    filter_launch_suggestions,
)
from bui.manager.path_suggest import (
    DEFAULT_PATH_SUGGEST_DEBOUNCE,
    PathSuggestController,
    PathSuggestion,
    format_path_suggestion,
)


class ConfirmActionModal(BaseFormModal[bool]):
    """Confirmation dialog for destructive compartment actions (Kill, Reset, Destroy)."""

    cancel_result = False
    cancel_button_id = "confirm-cancel-btn"
    submit_button_id = "confirm-ok-btn"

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
            yield Label(
                sanitize_terminal_text(self._title),
                classes="modal-title",
                id="confirm-title",
                markup=False,
            )
            with VerticalScroll(id="confirm-message-scroll"):
                yield Static(
                    sanitize_terminal_text(self._message, preserve_newlines=True),
                    id="confirm-message",
                    markup=False,
                )
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="confirm-cancel-btn", variant="default")
                yield Button(
                    self._confirm_label,
                    id="confirm-ok-btn",
                    variant=self._confirm_variant,
                )

    def _submit(self) -> None:
        self.dismiss(True)


class NewCompartmentModal(BaseFormModal[dict[str, Any] | None]):
    """Interactive modal for creating a new compartment (with host-mount path autosuggest)."""

    cancel_button_id = "new-comp-cancel-btn"
    submit_button_id = "new-comp-create-btn"
    error_widget_id = "new-comp-error"
    initial_focus_id = "new-comp-name"

    def __init__(
        self,
        available_policies: list[str] | None = None,
        *,
        home_dir: Path | None = None,
        profiles_dir: Path | None = None,
        debounce_seconds: float = DEFAULT_PATH_SUGGEST_DEBOUNCE,
    ) -> None:
        super().__init__()
        policies = list(available_policies or [])
        if not policies:
            policies = ["untrusted"]
        self._policies = policies
        self._default_policy = "untrusted" if "untrusted" in policies else policies[0]
        self._home_dir = home_dir
        self._profiles_dir = profiles_dir
        self._keyring_ready: bool = False
        self._mount_suggestions: list[PathSuggestion] = []
        self._path_suggester = PathSuggestController(
            self,
            on_results=self._apply_mount_suggestion_results,
            on_invalidate=self._clear_stale_mount_suggestions,
            home_dir=home_dir,
            debounce_seconds=debounce_seconds,
            skip_empty=True,
        )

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
                        yield Select(policy_options, value=self._default_policy, allow_blank=False, id="new-comp-policy")
                    with Vertical(classes="modal-col"):
                        yield Label("Color Tag:", classes="modal-label")
                        yield Select(color_options, value="blue", allow_blank=False, id="new-comp-color")

                yield Checkbox("Disposable (tmpfs home, wiped on exit)", value=False, id="new-comp-disposable")
                yield Static("", classes="modal-hint", id="new-comp-secrets-hint")
                yield Checkbox(
                    "Compact shell heading (hide bwrap/pasta commands)",
                    value=False,
                    id="new-comp-compact-header",
                )

                yield Label("Initial host mount (optional):", classes="modal-label")
                with Horizontal(classes="modal-mount-row"):
                    yield Input(placeholder="/path/to/project (optional, Tab complete)", id="new-comp-mount")
                    yield Checkbox("Read-write", value=False, id="new-comp-mount-rw")
                yield OptionList(id="new-comp-mount-suggestions", classes="hidden")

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

    def _update_secrets_default_hint(self) -> None:
        from bui.core.default_profiles import describe_secret_delivery_default

        policy_val = self.query_one("#new-comp-policy", Select).value
        policy_name = str(policy_val) if policy_val is not Select.NULL else self._default_policy
        disposable = bool(self.query_one("#new-comp-disposable", Checkbox).value)
        _mode, desc = describe_secret_delivery_default(
            policy_name,
            disposable=disposable,
            profiles_dir=self._profiles_dir,
        )
        storage = (
            "encrypted keyring"
            if self._keyring_ready
            else "plaintext (0600, keyring unavailable)"
        )
        self.query_one("#new-comp-secrets-hint", Static).update(
            Text(f"Managed secrets: {desc} · Storage: {storage}")
        )

    def on_mount(self) -> None:
        from bui.core.compartments import detect_keyring_status

        try:
            self._keyring_ready = detect_keyring_status().ready
        except Exception:
            self._keyring_ready = False
        self._fit_scroll_height()
        self._update_secrets_default_hint()
        super().on_mount()

    @on(Select.Changed, "#new-comp-policy")
    @on(Checkbox.Changed, "#new-comp-disposable")
    def _on_policy_or_disposable_changed(self) -> None:
        if self.is_mounted:
            self._update_secrets_default_hint()

    def on_unmount(self) -> None:
        self._path_suggester.cancel()

    def _clear_stale_mount_suggestions(self, _raw_text: str) -> None:
        self._mount_suggestions = []
        if not self.is_mounted:
            return
        opt_list = self.query_one("#new-comp-mount-suggestions", OptionList)
        opt_list.clear_options()
        opt_list.add_class("hidden")

    def on_resize(self) -> None:
        self._fit_scroll_height()

    def _apply_mount_suggestion_results(
        self,
        raw_text: str,
        suggestions: list[PathSuggestion],
        _hint: str | None,
    ) -> None:
        opt_list = self.query_one("#new-comp-mount-suggestions", OptionList)
        if not raw_text.strip() or not suggestions:
            self._mount_suggestions = []
            opt_list.clear_options()
            opt_list.add_class("hidden")
            return
        self._mount_suggestions = suggestions
        opt_list.clear_options()
        for idx, item in enumerate(suggestions):
            opt_list.add_option(Option(format_path_suggestion(item), id=str(idx)))
        opt_list.highlighted = 0
        opt_list.remove_class("hidden")

    def _apply_mount_suggestion(self, item: PathSuggestion) -> None:
        mount_input = self.query_one("#new-comp-mount", Input)
        mount_input.value = item.display_path
        mount_input.cursor_position = len(item.display_path)
        mount_input.remove_class("input-error")
        self.clear_error(hide=True)
        self._path_suggester.request(item.display_path, immediate=True)
        mount_input.focus()

    @on(Input.Changed, "#new-comp-mount")
    def _on_mount_changed(self, event: Input.Changed) -> None:
        event.input.remove_class("input-error")
        self.clear_error(hide=True)
        self._path_suggester.request(event.value)

    @on(OptionList.OptionSelected, "#new-comp-mount-suggestions")
    def _on_mount_suggestion_selected(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        mount_input = self.query_one("#new-comp-mount", Input)
        if not self._path_suggester.is_current(mount_input.value):
            return
        try:
            idx = int(event.option.id or "")
        except ValueError:
            return
        if 0 <= idx < len(self._mount_suggestions):
            self._apply_mount_suggestion(self._mount_suggestions[idx])

    def on_key(self, event: events.Key) -> None:
        mount_input = self.query_one("#new-comp-mount", Input)
        if (
            not mount_input.has_focus
            or not self._mount_suggestions
            or not self._path_suggester.is_current(mount_input.value)
        ):
            return
        opt_list = self.query_one("#new-comp-mount-suggestions", OptionList)
        if event.key == "down":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted if opt_list.highlighted is not None else -1
            opt_list.highlighted = min(cur + 1, len(self._mount_suggestions) - 1)
        elif event.key == "up":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted if opt_list.highlighted is not None else 0
            opt_list.highlighted = max(cur - 1, 0)
        elif event.key == "tab":
            idx = opt_list.highlighted if opt_list.highlighted is not None else 0
            if 0 <= idx < len(self._mount_suggestions):
                event.stop()
                event.prevent_default()
                self._apply_mount_suggestion(self._mount_suggestions[idx])

    @on(Input.Changed, "#new-comp-name")
    def on_name_changed(self, event: Input.Changed) -> None:
        raw = event.value.strip()
        slug = slugify_compartment_name(event.value)
        hint_label = self.query_one("#new-comp-name-hint", Static)
        if raw and slug and slug != raw:
            hint_label.update(Text(f"Will be saved as: {sanitize_terminal_text(slug)}"))
            hint_label.remove_class("hidden")
        else:
            hint_label.update("")
            hint_label.add_class("hidden")
        self.clear_error(hide=True)

    def _submit(self) -> None:
        raw_name = self.query_one("#new-comp-name", Input).value.strip()
        name = slugify_compartment_name(raw_name) if raw_name else raw_name
        try:
            validate_compartment_name(name)
        except CompartmentValidationError as e:
            self.show_error(str(e))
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
            from bui.core.profiles import check_protected_bind_path

            if self._home_dir is not None and (mount_str == "~" or mount_str.startswith("~/")):
                expanded_mount = self._home_dir if mount_str == "~" else (self._home_dir / mount_str[2:])
            else:
                expanded_mount = Path(mount_str).expanduser()
            resolved_mount = expanded_mount.resolve()
            blocked = check_protected_bind_path(resolved_mount)
            if blocked:
                self.show_error(blocked)
                self.query_one("#new-comp-mount", Input).add_class("input-error")
                return
            bound_dirs.append((resolved_mount, not mount_rw))

        self.dismiss({
            "name": name,
            "policy": str(policy_val),
            "color": str(color_val),
            "disposable": bool(disposable),
            "compact_header": bool(compact_header),
            "bound_dirs": bound_dirs,
            "description": description,
        })

    @on(Input.Submitted, "#new-comp-name")
    def on_name_submitted(self, _event: Input.Submitted) -> None:
        self._submit()


_SOURCE_BADGES: dict[str, tuple[str, str]] = {
    "compartment": ("app", "bold #22C55E"),
    "home": ("home", "bold cyan"),
    "desktop": ("desktop", "bold #60A5FA"),
    "path": ("cli", "dim"),
}


class LaunchCommandModal(BaseFormModal[dict[str, Any] | None]):
    """Modal for launching a command or `.desktop` app inside a compartment with fuzzy autosuggest."""

    cancel_button_id = "launch-cancel-btn"
    submit_button_id = "launch-ok-btn"
    error_widget_id = "launch-error"
    initial_focus_id = "launch-cmd-input"

    def __init__(
        self,
        compartment_name: str,
        *,
        compartment: Compartment | None = None,
        base_dir: Path | None = None,
        profiles_dir: Path | None = None,
        applications_dir: Path | None = None,
        bin_dir: Path | None = None,
        host_desktop_dirs: list[Path] | tuple[Path, ...] | None = None,
        path_env: str | None = None,
    ) -> None:
        super().__init__()
        self._compartment_name = compartment_name
        self._compartment = compartment
        self._base_dir = base_dir
        self._profiles_dir = profiles_dir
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
        self._selected_managed_item: LaunchSuggestion | None = None
        self._synced_managed_item: LaunchSuggestion | None = None
        self._extra_binds: list[str] = []
        self._extra_env: list[str] = []
        self._scope_unverified: bool = False
        self._suppress_scope_tracking: bool = False
        self._edited_bind_cwd: bool = False
        self._edited_no_secrets: bool = False
        self._edited_secrets: bool = False

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal launch-modal", id="launch-command-modal"):
            yield Label(
                f"Launch in '{sanitize_terminal_text(self._compartment_name)}'",
                classes="modal-title",
                markup=False,
            )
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
            with VerticalScroll(id="launch-permissions-scroll"):
                yield Static("", id="launch-permissions-preview", markup=False)
            yield Static("", classes="modal-error hidden", id="launch-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="launch-cancel-btn", variant="default")
                yield Button("Launch", id="launch-ok-btn", variant="primary")

    def on_mount(self) -> None:
        self._rebuild_suggestions("")
        self._refresh_permissions_preview()
        super().on_mount()
        self._load_host_suggestions_bg()

    def _resolve_chosen_item(self, cmd_text: str) -> LaunchSuggestion | None:
        """Resolve the suggestion that Enter/Launch currently targets (shared by preview & submit, #348)."""
        highlighted = self._highlighted_suggestion()
        chosen_item: LaunchSuggestion | None = None
        if highlighted is not None:
            if self._navigated_suggestion or not cmd_text:
                chosen_item = highlighted
            elif highlighted.label.lower() == cmd_text.lower() and highlighted.command != cmd_text:
                chosen_item = highlighted
        if (
            chosen_item is None
            and self._selected_managed_item is not None
            and cmd_text == self._selected_managed_item.command
        ):
            chosen_item = self._selected_managed_item
        return chosen_item

    def _resolve_effective_scope(
        self,
        chosen_item: LaunchSuggestion | None,
    ) -> tuple[bool, bool, list[str], list[str], list[str], bool]:
        """Resolve effective ``(bind_cwd, no_secrets, secret_names, extra_binds, extra_env, unverified)``.

        Per-field user edits override only the specific field edited so toggling
        Bind CWD on a highlighted managed launcher never drops its ``--no-secrets``
        or ``--secret`` restriction, and preview always matches submit (#348).
        """
        w_bind_cwd = bool(self.query_one("#launch-bind-cwd", Checkbox).value)
        w_no_secrets = bool(self.query_one("#launch-no-secrets", Checkbox).value)
        raw_secrets = self.query_one("#launch-secrets-input", Input).value.strip()
        w_secret_names = [
            tok.strip()
            for tok in raw_secrets.replace(",", " ").split()
            if tok.strip()
        ]

        if chosen_item is not None and chosen_item.managed and chosen_item.scope is not None:
            sc = chosen_item.scope
            return (
                w_bind_cwd if self._edited_bind_cwd else bool(sc.bind_cwd),
                w_no_secrets if self._edited_no_secrets else bool(sc.no_secrets),
                w_secret_names if self._edited_secrets else list(sc.secret_names),
                list(sc.extra_binds),
                list(sc.extra_env),
                not sc.verified,
            )

        return (
            w_bind_cwd,
            w_no_secrets,
            w_secret_names,
            list(self._extra_binds),
            list(self._extra_env),
            bool(self._scope_unverified),
        )

    def _effective_scope_for_preview(
        self,
    ) -> tuple[bool, bool, list[str], list[str], list[str], bool]:
        """Resolve effective ``(bind_cwd, no_secrets, secret_names, extra_binds, extra_env, unverified)``."""
        cmd_text = self.query_one("#launch-cmd-input", Input).value.strip()
        chosen_item = self._resolve_chosen_item(cmd_text)
        return self._resolve_effective_scope(chosen_item)

    def _sync_widgets_to_active_managed(self) -> None:
        """Keep unedited scope widgets synced when the highlighted/chosen managed launcher changes (#348)."""
        cmd_text = self.query_one("#launch-cmd-input", Input).value.strip()
        chosen = self._resolve_chosen_item(cmd_text)
        active_managed = (
            chosen
            if (chosen is not None and chosen.managed and chosen.scope is not None)
            else None
        )
        if active_managed is self._synced_managed_item:
            return
        self._synced_managed_item = active_managed
        sc = active_managed.scope if active_managed is not None else None
        target_bind = bool(sc.bind_cwd) if sc is not None else False
        target_nosec = bool(sc.no_secrets) if sc is not None else False
        target_secs = ", ".join(sc.secret_names) if sc is not None else ""

        self._suppress_scope_tracking = True
        try:
            if not self._edited_bind_cwd:
                bind_cb = self.query_one("#launch-bind-cwd", Checkbox)
                with bind_cb.prevent(Checkbox.Changed):
                    bind_cb.value = target_bind
            if not self._edited_no_secrets:
                nosec_cb = self.query_one("#launch-no-secrets", Checkbox)
                with nosec_cb.prevent(Checkbox.Changed):
                    nosec_cb.value = target_nosec
            if not self._edited_secrets:
                sec_in = self.query_one("#launch-secrets-input", Input)
                with sec_in.prevent(Input.Changed):
                    sec_in.value = target_secs
        finally:
            self._suppress_scope_tracking = False

    def _refresh_permissions_preview(self) -> None:
        """Render resolved pre-launch effective permissions without exposing secret values (#324, #348)."""
        try:
            preview_widget = self.query_one("#launch-permissions-preview", Static)
        except Exception:
            return
        if self._compartment is None:
            preview_widget.update(Text("Effective permissions: compartment metadata unavailable"))
            return

        from bui.core.launch import preview_compartment_permissions

        (
            bind_cwd,
            no_secrets,
            secret_names,
            extra_binds,
            extra_env,
            scope_unverified,
        ) = self._effective_scope_for_preview()
        if no_secrets and secret_names:
            preview_widget.update(
                Text("Effective permissions: clear either --no-secrets or specific secret keys")
            )
            return
        try:
            preview = preview_compartment_permissions(
                self._compartment_name,
                base_dir=self._base_dir,
                profiles_dir=self._profiles_dir,
                bind_paths=[Path(p) for p in extra_binds] or None,
                bind_env=extra_env or None,
                bind_cwd=bind_cwd,
                no_secrets=no_secrets,
                secret_names=secret_names or None,
            )
            lines = preview.format_lines(compact=True)
            if extra_env:
                env_keys = ", ".join(spec.split("=", 1)[0] for spec in extra_env)
                lines.append(f"Launcher extra env keys: {sanitize_terminal_text(env_keys)}")
            if scope_unverified:
                lines.append(
                    "Warning: Managed launcher has unverifiable scope metadata — "
                    "failing closed (secrets withheld unless explicitly granted)."
                )
            preview_widget.update(
                Text(
                    sanitize_terminal_text(
                        "\n".join(lines),
                        preserve_newlines=True,
                    )
                )
            )
        except Exception as e:
            preview_widget.update(
                Text(f"Effective permissions unavailable: {sanitize_terminal_text(str(e))}")
            )

    @on(Checkbox.Changed, "#launch-bind-cwd")
    def _on_bind_cwd_changed(self) -> None:
        if not self._suppress_scope_tracking:
            self._edited_bind_cwd = True
        self.clear_error(hide=True)
        self._refresh_permissions_preview()

    @on(Checkbox.Changed, "#launch-no-secrets")
    def _on_no_secrets_changed(self) -> None:
        if not self._suppress_scope_tracking:
            self._edited_no_secrets = True
        self.clear_error(hide=True)
        self._refresh_permissions_preview()

    @on(Input.Changed, "#launch-secrets-input")
    def _on_secrets_input_changed(self) -> None:
        if not self._suppress_scope_tracking:
            self._edited_secrets = True
        self.clear_error(hide=True)
        self._refresh_permissions_preview()

    @work(thread=True, exclusive=True, group="launch-suggest-load")
    def _load_host_suggestions_bg(self) -> None:
        # Run compartment home scan off the Textual UI thread as well (#317 / M-13).
        local_items = collect_compartment_suggestions(
            self._compartment,
            base_dir=self._base_dir,
            applications_dir=self._applications_dir,
            bin_dir=self._bin_dir,
        )
        self.app.call_from_thread(self._apply_local_suggestions, local_items)
        host_items = collect_host_suggestions(
            host_desktop_dirs=self._host_desktop_dirs,
            path_env=self._path_env,
        )
        self.app.call_from_thread(self._apply_host_suggestions, host_items)

    def _apply_local_suggestions(self, local_items: list[LaunchSuggestion]) -> None:
        if not self.is_mounted:
            return
        self._local_suggestions = local_items
        cur_query = self.query_one("#launch-cmd-input", Input).value
        self._rebuild_suggestions(cur_query)
        self._refresh_permissions_preview()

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
        safe_label = sanitize_terminal_text(item.label)
        safe_cmd = sanitize_terminal_text(item.command)
        safe_detail = sanitize_terminal_text(item.detail)
        t = Text()
        t.append(f"[{tag:<7}] ", style=style)
        t.append(safe_label, style="bold")
        if safe_cmd != safe_label:
            cmd_preview = safe_cmd if len(safe_cmd) <= 36 else safe_cmd[:33] + "..."
            t.append(f"  ({cmd_preview})", style="cyan")
        if safe_detail and safe_detail != safe_cmd:
            detail_preview = safe_detail if len(safe_detail) <= 34 else safe_detail[:31] + "..."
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
        self._sync_widgets_to_active_managed()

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

    def _apply_scope_controls(self, item: LaunchSuggestion | None) -> None:
        """Populate scope widgets from a selected managed launcher (or clear on unmanaged, #348)."""
        self._suppress_scope_tracking = True
        try:
            if item is not None and item.managed and item.scope is not None:
                sc = item.scope
                self._selected_managed_item = item
                self._synced_managed_item = item
                self._extra_binds = list(sc.extra_binds)
                self._extra_env = list(sc.extra_env)
                self._scope_unverified = not sc.verified
                self._edited_bind_cwd = False
                self._edited_no_secrets = False
                self._edited_secrets = False
                bind_cb = self.query_one("#launch-bind-cwd", Checkbox)
                nosec_cb = self.query_one("#launch-no-secrets", Checkbox)
                sec_in = self.query_one("#launch-secrets-input", Input)
                with bind_cb.prevent(Checkbox.Changed):
                    bind_cb.value = bool(sc.bind_cwd)
                with nosec_cb.prevent(Checkbox.Changed):
                    nosec_cb.value = bool(sc.no_secrets)
                with sec_in.prevent(Input.Changed):
                    sec_in.value = ", ".join(sc.secret_names)
            else:
                self._selected_managed_item = None
                self._synced_managed_item = None
                self._extra_binds = []
                self._extra_env = []
                self._scope_unverified = False
        finally:
            self._suppress_scope_tracking = False

    def _apply_suggestion_to_input(self, item: LaunchSuggestion) -> None:
        cmd_input = self.query_one("#launch-cmd-input", Input)
        cmd_input.value = item.command
        cmd_input.cursor_position = len(item.command)
        self._navigated_suggestion = False
        self._apply_scope_controls(item)
        if not self._user_toggled_detach:
            self._suppress_detach_tracking = True
            try:
                detach_cb = self.query_one("#launch-detach", Checkbox)
                target_detach = (
                    bool(item.scope.detach)
                    if (item.managed and item.scope is not None)
                    else (not item.terminal)
                )
                with detach_cb.prevent(Checkbox.Changed):
                    detach_cb.value = target_detach
            finally:
                self._suppress_detach_tracking = False
        self.clear_error(hide=True)
        self._refresh_permissions_preview()
        cmd_input.focus()

    @on(Checkbox.Changed, "#launch-detach")
    def _on_detach_changed(self) -> None:
        if not self._suppress_detach_tracking:
            self._user_toggled_detach = True

    @on(Input.Changed, "#launch-cmd-input")
    def _on_input_changed(self, event: Input.Changed) -> None:
        self._navigated_suggestion = False
        if (
            self._selected_managed_item is not None
            and event.value.strip() != self._selected_managed_item.command
        ):
            self._selected_managed_item = None
            self._extra_binds = []
            self._extra_env = []
            self._scope_unverified = False
        self._rebuild_suggestions(event.value)
        self._refresh_permissions_preview()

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
            self._sync_widgets_to_active_managed()
            self._refresh_permissions_preview()
        elif event.key == "up":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted if opt_list.highlighted is not None else 0
            opt_list.highlighted = max(cur - 1, 0)
            self._navigated_suggestion = True
            self._sync_widgets_to_active_managed()
            self._refresh_permissions_preview()
        elif event.key == "tab":
            item = self._highlighted_suggestion()
            if item is not None:
                event.stop()
                event.prevent_default()
                self._apply_suggestion_to_input(item)

    def _submit(self) -> None:
        cmd_text = self.query_one("#launch-cmd-input", Input).value.strip()
        detach_box = self.query_one("#launch-detach", Checkbox)
        detach = bool(detach_box.value)

        chosen_item = self._resolve_chosen_item(cmd_text)

        if chosen_item is not None:
            cmd_text = chosen_item.command
            if not self._user_toggled_detach:
                if chosen_item.managed and chosen_item.scope is not None:
                    detach = bool(chosen_item.scope.detach)
                else:
                    detach = not chosen_item.terminal

        if not cmd_text:
            self.show_error("Enter a command to launch.")
            return

        (
            bind_cwd,
            no_secrets,
            secret_names,
            extra_binds,
            extra_env,
            scope_unverified,
        ) = self._resolve_effective_scope(chosen_item)

        if no_secrets and secret_names:
            self.show_error("Cannot combine --no-secrets with specific secret keys.")
            return
        if scope_unverified and not no_secrets and not secret_names:
            self.show_error(
                "Managed launcher has unverifiable scope metadata: keep 'No secrets' "
                "checked or enter explicit --secret keys."
            )
            return

        payload: dict[str, Any] = {
            "command": cmd_text,
            "detach": detach,
            "bind_cwd": bind_cwd,
            "no_secrets": no_secrets,
            "secret_names": secret_names,
        }
        if extra_binds:
            payload["extra_binds"] = extra_binds
        if extra_env:
            payload["extra_env"] = extra_env
        self.dismiss(payload)

    @on(Input.Submitted, "#launch-cmd-input")
    def on_cmd_submitted(self, _event: Input.Submitted) -> None:
        self._submit()
