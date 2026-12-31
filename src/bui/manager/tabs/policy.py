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
    describe_secret_delivery_default,
    list_available_profile_names,
)
from bui.core.net.iptables import is_loopback_cidr
from bui.core.profiles import (
    ProfileError,
    ProfileValidationError,
    resolve_policy,
    resolve_policy_path,
)
from bui.manager.inspector_modals import PolicyEditorModal
from bui.manager.modals import ConfirmActionModal
from bui.manager.services import ManagerContext
from bui.manager.tabs.messages import CompartmentUpdated, InspectorStatus, RestartRequired

if TYPE_CHECKING:
    from bui.manager.app import CompartmentManagerApp


def _profile_allows_loopback(policy_name: str, profiles_dir: Path) -> bool:
    """Return True if the base profile permits intra-compartment loopback."""
    try:
        resolved = resolve_policy(
            policy_name,
            command=["/bin/true"],
            profiles_dir=profiles_dir,
            initialize=False,
            validate=True,
        )
    except (ProfileError, OSError):
        return False
    cfg = resolved.config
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

    @property
    def ctx(self) -> ManagerContext:
        return ManagerContext.from_app(self.manager_app)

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
        return _profile_allows_loopback(policy_name, self.ctx.profiles_dir)

    def populate(self, compartment: Compartment | None) -> None:
        self._compartment = compartment
        if compartment is None:
            return
        self._populating = True
        self._loopback_touched = False
        try:
            policies = list_available_profile_names(self.ctx.profiles_dir)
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
                str(event.value), self.ctx.profiles_dir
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
        raw_talk_items = [x.strip() for x in raw_talk.split(",") if x.strip()]
        from bui.core.desktop.dbus_proxy import DBusProxyError, validate_dbus_name

        new_talk: list[str] = []
        for entry in raw_talk_items:
            try:
                validated = validate_dbus_name(entry)
            except DBusProxyError as e:
                self.post_message(InspectorStatus(f"Error: {e}"))
                return
            if validated not in new_talk:
                new_talk.append(validated)
        added_talk = [name for name in new_talk if name not in old.dbus_talk]

        before_sec_mode, _ = describe_secret_delivery_default(
            old.policy,
            disposable=old.disposable,
            profiles_dir=self.ctx.profiles_dir,
        )
        after_sec_mode, _ = describe_secret_delivery_default(
            new_policy,
            disposable=new_disposable,
            profiles_dir=self.ctx.profiles_dir,
        )

        def _commit_save() -> None:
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
                    base_allows = _profile_allows_loopback(fresh.policy, self.ctx.profiles_dir)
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
                    base_dir=self.ctx.base_dir,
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

        def _maybe_confirm_dbus_talk() -> None:
            if not added_talk:
                _commit_save()
                return

            def _on_confirm_dbus_talk(confirmed: bool) -> None:
                if confirmed:
                    _commit_save()

            added_list = ", ".join(added_talk)
            self.app.push_screen(
                ConfirmActionModal(
                    "Grant D-Bus --talk= access?",
                    (
                        f"Adding D-Bus --talk= entry/entries ({added_list}) to '{old.name}' "
                        "grants access to ALL interfaces on each target's owning unique bus "
                        "connection (which on KDE/GNOME/Cinnamon may be shared by privileged "
                        "desktop shell services such as plasmashell or gnome-shell).\n\n"
                        "Proceed with adding these --talk= rules?"
                    ),
                    confirm_label="Add --talk= Rules",
                    confirm_variant="warning",
                ),
                _on_confirm_dbus_talk,
            )

        if before_sec_mode == "explicit" and after_sec_mode == "all":
            def _on_confirm_widen(confirmed: bool) -> None:
                if confirmed:
                    _maybe_confirm_dbus_talk()

            self.app.push_screen(
                ConfirmActionModal(
                    "Expand managed secret delivery?",
                    (
                        f"Saving these changes switches '{old.name}' from explicit secret selection "
                        "(--secret KEY) to delivering ALL stored compartment secrets automatically "
                        "on persistent launches.\n\nProceed with expanded credential access?"
                    ),
                    confirm_label="Allow All Secrets",
                    confirm_variant="warning",
                ),
                _on_confirm_widen,
            )
            return

        _maybe_confirm_dbus_talk()

    @on(Button.Pressed, "#btn-edit-base-profile")
    def _on_edit_base_profile(self) -> None:
        if self._compartment is None:
            return
        profile_name = self._compartment.policy
        _stem, profile_path, _is_bare, expected_path = resolve_policy_path(
            profile_name,
            profiles_dir=self.ctx.profiles_dir,
            initialize=False,
            materialize_builtin=True,
        )
        if profile_path is None:
            self.post_message(InspectorStatus(f"Policy file not found: {expected_path}"))
            return

        def _on_saved(saved: bool) -> None:
            if not saved:
                return
            if self._compartment is not None and self._compartment.network.allow_loopback is None:
                loopback_cb = self.query_one("#insp-allow-loopback", Checkbox)
                with loopback_cb.prevent(Checkbox.Changed):
                    loopback_cb.value = _profile_allows_loopback(
                        self._compartment.policy, self.ctx.profiles_dir
                    )
            self.post_message(RestartRequired())
            self.post_message(InspectorStatus(f"Updated base policy '{profile_name}'"))

        try:
            modal = PolicyEditorModal(profile_path)
        except (ProfileError, ProfileValidationError) as e:
            self.post_message(InspectorStatus(f"Error loading policy: {e}"))
            return
        self.app.push_screen(modal, _on_saved)
