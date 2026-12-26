"""Modal dialogs for profile management."""

from __future__ import annotations

from pathlib import Path

from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Static

from bui.core.default_profiles import (
    list_available_profile_names,
    materialize_builtin_profile,
)
from bui.core.profiles import Profile, BUI_PROFILES_DIR


class ProfileListItem(Static):
    """A clickable profile list item."""

    def __init__(self, name: str, profiles_dir: Path) -> None:
        super().__init__(name)
        self.profile_name = name
        self.profiles_dir = profiles_dir
        self.add_class("profile-list-item")

    def on_click(self) -> None:
        """Handle click - materialize built-in if needed and dismiss with profile path."""
        path = self.profiles_dir / f"{self.profile_name}.json"
        if not path.exists():
            materialized = materialize_builtin_profile(self.profile_name, self.profiles_dir)
            if materialized is not None:
                path = materialized
        self.screen.dismiss(path)


class LoadProfileModal(ModalScreen[Path | None]):
    """Modal for loading a saved or built-in profile."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, profiles_dir: Path | None = None) -> None:
        super().__init__()
        self._profiles_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR

    def compose(self) -> ComposeResult:
        with Vertical(id="load-profile-modal"):
            yield Label("Load Profile", id="modal-title")
            with VerticalScroll(id="modal-profile-list"):
                names = list_available_profile_names(self._profiles_dir)
                if names:
                    for name in names:
                        yield ProfileListItem(name, self._profiles_dir)
                else:
                    yield Static("No saved profiles", id="no-profiles")
            with Horizontal(id="modal-buttons"):
                yield Button("Cancel", id="cancel-btn", variant="default")

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#cancel-btn")
    def on_cancel(self, event: Button.Pressed) -> None:
        self.dismiss(None)


class SaveProfileModal(ModalScreen[str | None]):
    """Modal for saving current config as a profile."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, initial_name: str = "") -> None:
        super().__init__()
        self._initial_name = initial_name

    def compose(self) -> ComposeResult:
        with Vertical(id="save-profile-modal"):
            yield Label("Save Profile", id="modal-title")
            yield Input(
                value=self._initial_name,
                placeholder="Profile name...",
                id="profile-name-input",
            )
            with Horizontal(id="modal-buttons"):
                yield Button("Cancel", id="cancel-btn", variant="default")
                yield Button("Save", id="save-btn", variant="success")

    def on_mount(self) -> None:
        self.query_one("#profile-name-input", Input).focus()

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#cancel-btn")
    def on_cancel(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#save-btn")
    def on_save(self, event: Button.Pressed) -> None:
        name = self.query_one("#profile-name-input", Input).value.strip()
        if name:
            self.dismiss(name)

    @on(Input.Submitted, "#profile-name-input")
    def on_input_submitted(self, event: Input.Submitted) -> None:
        name = event.value.strip()
        if name:
            self.dismiss(name)
