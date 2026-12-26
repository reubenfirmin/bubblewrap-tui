"""Policy & Overrides tab widget for CompartmentInspectorScreen."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Checkbox, Input, Label, Select

from bui.core.compartments import (
    COMPARTMENT_COLORS,
    Compartment,
    CompartmentError,
    save_compartment,
)
from bui.core.default_profiles import (
    list_available_profile_names,
    materialize_builtin_profile,
)
from bui.core.profiles import ProfileError, ProfileValidationError
from bui.manager.inspector_modals import PolicyEditorModal
from bui.manager.tabs.messages import CompartmentUpdated, InspectorStatus, RestartRequired

if TYPE_CHECKING:
    from bui.manager.app import CompartmentManagerApp


class PolicyTab(Vertical):
    """Self-contained Policy & Overrides tab with embedded bui.tui profile editor."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._compartment: Compartment | None = None

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="policy-form-scroll"):
            yield Label("Base Policy:", classes="modal-label")
            yield Select([("untrusted", "untrusted")], value="untrusted", allow_blank=False, id="insp-policy-select")
            yield Label("Color Tag:", classes="modal-label")
            yield Select([(c, c) for c in COMPARTMENT_COLORS], value="blue", allow_blank=False, id="insp-color-select")
            yield Checkbox("Disposable (tmpfs home)", value=False, id="insp-disposable")
            yield Label("Description:", classes="modal-label")
            yield Input(placeholder="Description", id="insp-description")
            yield Label("Extra D-Bus talk rules (comma-separated):", classes="modal-label")
            yield Input(placeholder="e.g., org.mpris.MediaPlayer2.*", id="insp-dbus-talk")
        with Horizontal(classes="inspector-actions"):
            yield Button("Save Overrides", id="btn-save-policy", variant="success")
            yield Button("Edit Base Profile (bui.tui)", id="btn-edit-base-profile", variant="primary")

    def populate(self, compartment: Compartment | None) -> None:
        self._compartment = compartment
        if compartment is None:
            return
        policies = list_available_profile_names(self.manager_app.profiles_dir)
        if compartment.policy not in policies:
            policies.insert(0, compartment.policy)

        policy_select = self.query_one("#insp-policy-select", Select)
        policy_select.set_options([(p, p) for p in policies])
        policy_select.value = compartment.policy

        self.query_one("#insp-color-select", Select).value = compartment.color
        self.query_one("#insp-disposable", Checkbox).value = compartment.disposable
        self.query_one("#insp-description", Input).value = compartment.description
        self.query_one("#insp-dbus-talk", Input).value = ", ".join(compartment.dbus_talk)

    @on(Button.Pressed, "#btn-save-policy")
    def _on_save_policy(self) -> None:
        if self._compartment is None:
            return
        new_policy = str(self.query_one("#insp-policy-select", Select).value)
        new_color = str(self.query_one("#insp-color-select", Select).value)
        new_disposable = bool(self.query_one("#insp-disposable", Checkbox).value)
        new_desc = self.query_one("#insp-description", Input).value.strip()
        raw_talk = self.query_one("#insp-dbus-talk", Input).value.strip()
        new_talk = [x.strip() for x in raw_talk.split(",") if x.strip()]

        immutable_changed = (
            new_policy != self._compartment.policy
            or new_disposable != self._compartment.disposable
            or new_talk != self._compartment.dbus_talk
        )

        self._compartment.policy = new_policy
        self._compartment.color = new_color
        self._compartment.disposable = new_disposable
        self._compartment.description = new_desc
        self._compartment.dbus_talk = new_talk

        try:
            save_compartment(self._compartment, base_dir=self.manager_app.base_dir)
        except CompartmentError as e:
            self.post_message(InspectorStatus(f"Error: {e}"))
            return

        self.post_message(CompartmentUpdated(recalc_usage=False))
        if immutable_changed:
            self.post_message(RestartRequired())
        self.post_message(InspectorStatus("Saved compartment policy overrides"))

    @on(Button.Pressed, "#btn-edit-base-profile")
    def _on_edit_base_profile(self) -> None:
        if self._compartment is None:
            return
        profile_name = self._compartment.policy
        profile_path = (
            Path(profile_name).expanduser()
            if "/" in profile_name
            else self.manager_app.profiles_dir / f"{profile_name}.json"
        )
        if not profile_path.exists() and "/" not in profile_name:
            materialized = materialize_builtin_profile(profile_name, self.manager_app.profiles_dir)
            if materialized is not None:
                profile_path = materialized
        if not profile_path.exists():
            self.post_message(InspectorStatus(f"Profile file not found: {profile_path}"))
            return

        def _on_saved(saved: bool) -> None:
            if not saved:
                return
            self.post_message(RestartRequired())
            self.post_message(InspectorStatus(f"Updated base profile '{profile_name}'"))

        try:
            modal = PolicyEditorModal(profile_path)
        except (ProfileError, ProfileValidationError) as e:
            self.post_message(InspectorStatus(f"Error loading profile: {e}"))
            return
        self.app.push_screen(modal, _on_saved)
