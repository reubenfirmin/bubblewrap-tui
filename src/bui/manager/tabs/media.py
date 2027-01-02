"""Live global and per-compartment PipeWire permissions."""

from __future__ import annotations

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Static

from bui.core.compartments import Compartment
from bui.core.fileutils import sanitize_terminal_text
from bui.core.desktop.pipewire_media import (
    MEDIA_CLASSES,
    PipeWireMediaError,
    install_wireplumber_policy,
    set_compartment_media_permission,
    set_global_media_permission,
)
from bui.manager.media_ui import (
    MEDIA_ICONS,
    MEDIA_LABELS,
    MediaSnapshot,
    can_offer_wireplumber_setup,
    read_media_snapshot,
)
from bui.manager.modals import ConfirmActionModal
from bui.manager.tabs.messages import InspectorStatus


class MediaTab(VerticalScroll):
    """Show one setup action or the two permission scopes for each device."""

    _compartment: Compartment | None = None
    _snapshot: MediaSnapshot | None = None
    _installing = False

    def compose(self) -> ComposeResult:
        yield Static("", id="media-warning", markup=False, classes="hidden")
        yield Static("", id="media-hint", markup=False)
        yield Button("Setup", id="btn-media-setup", variant="primary", disabled=True)
        with Vertical(id="media-controls", classes="hidden"):
            with Horizontal(classes="media-head"):
                yield Static("Device", classes="media-device")
                yield Static("Global", classes="media-global")
                yield Static("Compartment", classes="media-local")
                yield Static("Access", classes="media-access")
            for device in MEDIA_CLASSES:
                with Horizontal(classes="media-row"):
                    yield Static(f"[{MEDIA_ICONS[device]}] {MEDIA_LABELS[device]}", classes="media-device")
                    yield Button("?", id=f"btn-global-{device}", name=device, classes="media-global")
                    yield Button("?", id=f"btn-insp-{device}", name=device, classes="media-local")
                    yield Static("", id=f"access-{device}", classes="media-access")

    def render_state(self, compartment: Compartment, snapshot: MediaSnapshot, mode: str) -> None:
        self._compartment = compartment
        warning = self.query_one("#media-warning", Static)
        warning.display = mode in ("raw", "mixed")
        if warning.display:
            warning.update("⚠ Apps with raw PipeWire access bypass these controls.")
        if not self._installing:
            self._render_controls(snapshot)

    def _render_controls(self, snapshot: MediaSnapshot) -> None:
        self._snapshot = snapshot
        comp = self._compartment
        if comp is None:
            return
        status, state, error = snapshot
        hint = self.query_one("#media-hint", Static)
        setup = self.query_one("#btn-media-setup", Button)
        setup.display = not status.ready and not error
        setup.disabled = not can_offer_wireplumber_setup(status)
        self.query_one("#media-controls").set_class(not status.ready, "hidden")
        if error:
            hint.update(f"Device access unknown. Press r to refresh. {sanitize_terminal_text(str(error))}")
        elif not status.ready:
            hint.update(
                "Set up WirePlumber to control speaker, camera and microphone access."
                if can_offer_wireplumber_setup(status) and not status.policy_files_installed
                else sanitize_terminal_text(status.reason)
            )
        else:
            hint.update("Enable both switches for access. Global affects every compartment.")
        if not status.ready:
            return

        local = state.compartment_perms(comp.media_id) if state else None
        effective = state.effective(comp.media_id) if state else None
        for device in MEDIA_CLASSES:
            for scope, perms in (("global", state.global_perms if state else None), ("insp", local)):
                button = self.query_one(f"#btn-{scope}-{device}", Button)
                enabled = perms.get(device) if perms else None
                button.disabled = enabled is None
                button.label = "?" if enabled is None else ("On" if enabled else "Off")
                button.variant = "success" if enabled else "default"
                target = "all compartments" if scope == "global" else sanitize_terminal_text(comp.name)
                button.tooltip = f"{MEDIA_LABELS[device]} · {target}"

            access = self.query_one(f"#access-{device}", Static)
            if effective is None:
                access.update("Unknown")
            elif effective.get(device):
                access.update(Text("Allowed", style="bold #22C55E"))
            elif local and local.get(device):
                access.update(Text("Global off", style="#F59E0B"))
            else:
                access.update("Blocked")

    @on(Button.Pressed, "#media-controls Button")
    def _toggle(self, event: Button.Pressed) -> None:
        comp, snapshot = self._compartment, self._snapshot
        device = event.button.name
        if comp is None or not snapshot or not snapshot.status.ready or device not in MEDIA_CLASSES:
            return
        state = snapshot.state
        if state is None or self._installing:
            return
        try:
            if event.button.has_class("media-global"):
                enabled = not state.global_perms.get(device)
                updated = set_global_media_permission(device, enabled)
                target = "Global"
            else:
                enabled = not state.compartment_perms(comp.media_id).get(device)
                updated = set_compartment_media_permission(comp.media_id, device, enabled)
                target = sanitize_terminal_text(comp.name)
        except PipeWireMediaError as exc:
            self._render_controls(read_media_snapshot())
            self.post_message(
                InspectorStatus(f"Could not change access. {sanitize_terminal_text(str(exc))}")
            )
            return
        self._render_controls(MediaSnapshot(snapshot.status, updated))
        self.post_message(InspectorStatus(f"{target} · {MEDIA_LABELS[device]} {'on' if enabled else 'off'}"))

    @on(Button.Pressed, "#btn-media-setup")
    def _confirm_setup(self) -> None:
        self.app.push_screen(
            ConfirmActionModal(
                "Set up sound and camera access?",
                "Install the bui media policy and restart WirePlumber? "
                "Host audio will pause briefly. Setup leaves device permissions off.",
                confirm_label="Install & Reload",
                confirm_variant="primary",
            ),
            self._start_setup,
        )

    def _start_setup(self, confirmed: bool) -> None:
        if not confirmed or self._installing or not self._snapshot:
            return
        if not can_offer_wireplumber_setup(self._snapshot.status):
            return
        self._installing = True
        self.query_one("#btn-media-setup", Button).disabled = True
        self.query_one("#media-hint", Static).update("Setting up WirePlumber…")
        self._install_policy()

    @work(thread=True, exclusive=True, group="media-setup")
    def _install_policy(self) -> None:
        try:
            install_wireplumber_policy(restart_service=True)
        except (OSError, PipeWireMediaError) as exc:
            message = f"Setup failed. {sanitize_terminal_text(str(exc))}"
        else:
            message = "WirePlumber policy installed."
        self.app.call_from_thread(self._finish_setup, read_media_snapshot(), message)

    def _finish_setup(self, snapshot: MediaSnapshot, message: str) -> None:
        self._installing = False
        if self.is_mounted:
            self._render_controls(snapshot)
            self.post_message(InspectorStatus(message))
