"""Modal dialogs for the bui Compartment Manager TUI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Label, Select, Static

from bui.core.compartments import (
    COMPARTMENT_COLORS,
    CompartmentValidationError,
    validate_compartment_name,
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
            yield Label(self._title, classes="modal-title", id="confirm-title")
            yield Static(self._message, id="confirm-message")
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
        for builtin in ("untrusted", "ai-cli", "ai-gui-electron", "browser"):
            if builtin not in policies:
                policies.append(builtin)
        self._policies = policies

    def compose(self) -> ComposeResult:
        policy_options = [(p, p) for p in self._policies]
        color_options = [(c, c) for c in COMPARTMENT_COLORS]

        with Vertical(classes="manager-modal", id="new-compartment-modal"):
            yield Label("New Compartment", classes="modal-title")

            with VerticalScroll(classes="modal-scroll"):
                yield Label("Name:", classes="modal-label")
                yield Input(placeholder="e.g., antigravity, work-agents, chrome-untrusted", id="new-comp-name")

                yield Label("Base Policy:", classes="modal-label")
                yield Select(policy_options, value=self._policies[0], allow_blank=False, id="new-comp-policy")

                yield Label("Color Tag:", classes="modal-label")
                yield Select(color_options, value="blue", allow_blank=False, id="new-comp-color")

                yield Checkbox("Disposable (tmpfs home, wiped on exit)", value=False, id="new-comp-disposable")

                yield Label("Initial host mount (optional):", classes="modal-label")
                yield Input(placeholder="/path/to/project (optional)", id="new-comp-mount")
                yield Checkbox("Mount read-write", value=False, id="new-comp-mount-rw")

                yield Label("Description (optional):", classes="modal-label")
                yield Input(placeholder="Short description", id="new-comp-desc")

            yield Static("", classes="modal-error", id="new-comp-error")

            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="new-comp-cancel-btn", variant="default")
                yield Button("Create", id="new-comp-create-btn", variant="success")

    def on_mount(self) -> None:
        self.query_one("#new-comp-name", Input).focus()

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#new-comp-cancel-btn")
    def on_cancel(self, _event: Button.Pressed) -> None:
        self.dismiss(None)

    def _submit(self) -> None:
        name = self.query_one("#new-comp-name", Input).value.strip()
        error_label = self.query_one("#new-comp-error", Static)
        try:
            validate_compartment_name(name)
        except CompartmentValidationError as e:
            error_label.update(str(e))
            return

        policy_val = self.query_one("#new-comp-policy", Select).value
        color_val = self.query_one("#new-comp-color", Select).value
        disposable = self.query_one("#new-comp-disposable", Checkbox).value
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

    def _submit(self) -> None:
        dst_name = self.query_one("#clone-dst-name", Input).value.strip()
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


class LaunchCommandModal(ModalScreen[dict[str, Any] | None]):
    """Modal for launching a command inside a compartment."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, compartment_name: str) -> None:
        super().__init__()
        self._compartment_name = compartment_name

    def compose(self) -> ComposeResult:
        with Vertical(classes="manager-modal", id="launch-command-modal"):
            yield Label(f"Launch in '{self._compartment_name}'", classes="modal-title")
            yield Label("Command to execute:", classes="modal-label")
            yield Input(placeholder="e.g., /usr/bin/firefox, pi, /bin/bash", id="launch-cmd-input")
            yield Checkbox("Detach (background GUI app, no PTY)", value=True, id="launch-detach")
            yield Checkbox("Bind current directory read-write (--bind-cwd)", value=False, id="launch-bind-cwd")
            yield Static("", classes="modal-error", id="launch-error")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cancel", id="launch-cancel-btn", variant="default")
                yield Button("Launch", id="launch-ok-btn", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#launch-cmd-input", Input).focus()

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#launch-cancel-btn")
    def on_cancel(self, _event: Button.Pressed) -> None:
        self.dismiss(None)

    def _submit(self) -> None:
        cmd_text = self.query_one("#launch-cmd-input", Input).value.strip()
        if not cmd_text:
            self.query_one("#launch-error", Static).update("Enter a command to launch.")
            return
        detach = self.query_one("#launch-detach", Checkbox).value
        bind_cwd = self.query_one("#launch-bind-cwd", Checkbox).value
        self.dismiss({
            "command": cmd_text,
            "detach": bool(detach),
            "bind_cwd": bool(bind_cwd),
        })

    @on(Button.Pressed, "#launch-ok-btn")
    def on_launch(self, _event: Button.Pressed) -> None:
        self._submit()

    @on(Input.Submitted, "#launch-cmd-input")
    def on_cmd_submitted(self, _event: Input.Submitted) -> None:
        self._submit()
