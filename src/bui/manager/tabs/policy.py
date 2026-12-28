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
    update_compartment,
)
from bui.core.default_profiles import (
    get_builtin_profile_data,
    list_available_profile_names,
    materialize_builtin_profile,
)
from bui.core.model.sandbox_config import SandboxConfig
from bui.core.net.iptables import is_loopback_cidr
from bui.core.profiles import Profile, ProfileError, ProfileValidationError, deserialize
from bui.manager.inspector_modals import PolicyEditorModal
from bui.manager.tabs.messages import CompartmentUpdated, InspectorStatus, RestartRequired

if TYPE_CHECKING:
    from bui.manager.app import CompartmentManagerApp


def _profile_allows_loopback(policy_name: str, profiles_dir: Path) -> bool:
    """Return True if the base profile permits intra-compartment loopback."""
    cfg: SandboxConfig | None = None
    profile_path = (
        Path(policy_name).expanduser()
        if "/" in policy_name
        else profiles_dir / f"{policy_name}.json"
    )
    if profile_path.exists():
        try:
            cfg, _ = Profile(profile_path).load(["/bin/true"])
        except (ProfileError, ProfileValidationError, OSError):
            cfg = None
    if cfg is None and "/" not in policy_name:
        data = get_builtin_profile_data(policy_name)
        if data is not None:
            try:
                cfg = deserialize(SandboxConfig, data, command=["/bin/true"])
            except (ValueError, KeyError, TypeError):
                cfg = None
    if cfg is None:
        return False
    if cfg.network.allow_loopback is not None:
        return bool(cfg.network.allow_loopback)
    if cfg.network.network_mode == "audit":
        return False
    if cfg.network.ip_mode == "blacklist" and any(
        is_loopback_cidr(c) for c in cfg.network.ip_cidrs
    ):
        return False
    return True


class PolicyTab(Vertical):
    """Self-contained Policy & Overrides tab with embedded bui.tui profile editor."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._compartment: Compartment | None = None
        self._populating: bool = False
        self._loopback_touched: bool = False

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
            yield Checkbox(
                "Compact shell heading (hide bwrap/pasta commands)",
                value=False,
                id="insp-compact-header",
            )
            yield Checkbox(
                "Allow internal loopback (127.0.0.1 / ::1 inside compartment only; host stays isolated)",
                value=False,
                id="insp-allow-loopback",
            )
            yield Label("Description:", classes="modal-label")
            yield Input(placeholder="Description", id="insp-description")
            yield Label("Extra D-Bus talk rules (comma-separated):", classes="modal-label")
            yield Input(placeholder="e.g., org.mpris.MediaPlayer2.*", id="insp-dbus-talk")
        with Horizontal(classes="inspector-actions"):
            yield Button("Save Overrides", id="btn-save-policy", variant="success")
            yield Button("Edit Base Policy", id="btn-edit-base-profile", variant="primary")

    def _effective_loopback(self, policy_name: str, override: bool | None) -> bool:
        if override is not None:
            return override
        return _profile_allows_loopback(policy_name, self.manager_app.profiles_dir)

    def populate(self, compartment: Compartment | None) -> None:
        self._compartment = compartment
        if compartment is None:
            return
        self._populating = True
        self._loopback_touched = False
        try:
            policies = list_available_profile_names(self.manager_app.profiles_dir)
            if compartment.policy not in policies:
                policies.insert(0, compartment.policy)

            policy_select = self.query_one("#insp-policy-select", Select)
            policy_select.set_options([(p, p) for p in policies])
            policy_select.value = compartment.policy

            self.query_one("#insp-color-select", Select).value = compartment.color
            self.query_one("#insp-disposable", Checkbox).value = compartment.disposable
            self.query_one("#insp-compact-header", Checkbox).value = compartment.compact_header
            loopback_cb = self.query_one("#insp-allow-loopback", Checkbox)
            with loopback_cb.prevent(Checkbox.Changed):
                loopback_cb.value = self._effective_loopback(
                    compartment.policy,
                    compartment.network.allow_loopback,
                )
            self.query_one("#insp-description", Input).value = compartment.description
            self.query_one("#insp-dbus-talk", Input).value = ", ".join(compartment.dbus_talk)
        finally:
            self._populating = False

    @on(Select.Changed, "#insp-policy-select")
    def _on_policy_select_changed(self, event: Select.Changed) -> None:
        if self._populating or self._compartment is None:
            return
        if self._compartment.network.allow_loopback is not None:
            return
        if event.value is Select.NULL:
            return
        loopback_cb = self.query_one("#insp-allow-loopback", Checkbox)
        with loopback_cb.prevent(Checkbox.Changed):
            loopback_cb.value = _profile_allows_loopback(
                str(event.value), self.manager_app.profiles_dir
            )

    @on(Checkbox.Changed, "#insp-allow-loopback")
    def _on_loopback_changed(self) -> None:
        if not self._populating:
            self._loopback_touched = True

    @on(Button.Pressed, "#btn-save-policy")
    def _on_save_policy(self) -> None:
        if self._compartment is None:
            return
        old = self._compartment
        new_policy = str(self.query_one("#insp-policy-select", Select).value)
        new_color = str(self.query_one("#insp-color-select", Select).value)
        new_disposable = bool(self.query_one("#insp-disposable", Checkbox).value)
        new_compact_header = bool(self.query_one("#insp-compact-header", Checkbox).value)
        loopback_checked = bool(self.query_one("#insp-allow-loopback", Checkbox).value)
        loopback_touched = self._loopback_touched
        new_desc = self.query_one("#insp-description", Input).value.strip()
        raw_talk = self.query_one("#insp-dbus-talk", Input).value.strip()
        new_talk = [x.strip() for x in raw_talk.split(",") if x.strip()]

        immutable_changed = False

        def _apply_policy_edits(fresh: Compartment) -> None:
            nonlocal immutable_changed
            before_immutable = (
                fresh.policy,
                fresh.disposable,
                fresh.network.allow_loopback,
                list(fresh.dbus_talk),
            )
            if new_policy != old.policy:
                fresh.policy = new_policy
            if new_color != old.color:
                fresh.color = new_color
            if new_disposable != old.disposable:
                fresh.disposable = new_disposable
            if new_compact_header != old.compact_header:
                fresh.compact_header = new_compact_header
            if loopback_touched:
                base_allows = _profile_allows_loopback(fresh.policy, self.manager_app.profiles_dir)
                fresh.network.allow_loopback = (
                    None if loopback_checked == base_allows else loopback_checked
                )
            if new_desc != old.description:
                fresh.description = new_desc
            if new_talk != old.dbus_talk:
                fresh.dbus_talk = new_talk
            immutable_changed = (
                fresh.policy,
                fresh.disposable,
                fresh.network.allow_loopback,
                list(fresh.dbus_talk),
            ) != before_immutable

        try:
            updated = update_compartment(
                old.name,
                _apply_policy_edits,
                base_dir=self.manager_app.base_dir,
                expected_media_id=old.media_id,
            )
        except CompartmentError as e:
            self.post_message(InspectorStatus(f"Error: {e}"))
            return

        self.populate(updated)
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
            self.post_message(InspectorStatus(f"Policy file not found: {profile_path}"))
            return

        def _on_saved(saved: bool) -> None:
            if not saved:
                return
            if self._compartment is not None and self._compartment.network.allow_loopback is None:
                loopback_cb = self.query_one("#insp-allow-loopback", Checkbox)
                with loopback_cb.prevent(Checkbox.Changed):
                    loopback_cb.value = _profile_allows_loopback(
                        self._compartment.policy, self.manager_app.profiles_dir
                    )
            self.post_message(RestartRequired())
            self.post_message(InspectorStatus(f"Updated base policy '{profile_name}'"))

        try:
            modal = PolicyEditorModal(profile_path)
        except (ProfileError, ProfileValidationError) as e:
            self.post_message(InspectorStatus(f"Error loading policy: {e}"))
            return
        self.app.push_screen(modal, _on_saved)
