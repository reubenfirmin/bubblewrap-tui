"""Secrets management tab widget for CompartmentInspectorScreen."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Static

from bui.core.compartments import (
    CompartmentError,
    detect_keyring_status,
    list_compartment_secret_keys,
    load_compartment,
    load_compartment_secrets,
    migrate_compartment_secrets,
    remove_compartment_secret,
    set_compartment_secret,
)
from bui.core.fileutils import sanitize_terminal_text
from bui.manager.inspector_modals import SetSecretModal
from bui.manager.modals import ConfirmActionModal
from bui.manager.services import ManagerContext
from bui.manager.tabs.messages import InspectorStatus, RestartRequired

if TYPE_CHECKING:
    from bui.manager.app import CompartmentManagerApp


class SecretsTab(Vertical):
    """Self-contained per-compartment secrets tab (masked values, 0600 storage)."""

    def __init__(self, compartment_name: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self.compartment_name = compartment_name
        self._keys: list[str] = []
        self._revealed: set[str] = set()
        self._media_id: str | None = None
        self._backend: str = "plaintext"

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

    @property
    def ctx(self) -> ManagerContext:
        return ManagerContext.from_app(self.manager_app)

    def compose(self) -> ComposeResult:
        yield Static(
            "Stored in compartment secrets.env (0600) and sourced via RO /run/bui-secrets.env — "
            "never passed in bwrap argv or printed in banners.",
            id="secrets-hint",
            classes="tab-hint",
        )
        yield DataTable(id="secrets-table", cursor_type="row", zebra_stripes=True)
        with Horizontal(classes="inspector-actions"):
            yield Button("+ Add / Update Secret", id="btn-add-secret", variant="success")
            yield Button("👁 Reveal / Hide", id="btn-toggle-reveal-secret", variant="primary")
            yield Button("Migrate to Keyring", id="btn-migrate-secrets", variant="warning")
            yield Button("Remove Selected", id="btn-remove-secret", variant="error")

    def on_mount(self) -> None:
        self.query_one("#secrets-table", DataTable).add_columns("Variable", "Value")

    def render_secrets(self, *, expected_media_id: str | None = None) -> str | None:
        """Refresh backend hint and secrets table. Returns error message if value loading failed."""
        if expected_media_id is not None:
            self._media_id = expected_media_id
        try:
            comp = load_compartment(self.compartment_name, base_dir=self.ctx.base_dir)
            if self._media_id is None:
                self._media_id = comp.media_id
            elif comp.media_id != self._media_id:
                self._revealed.clear()
                self.post_message(
                    InspectorStatus(
                        f"Error: Compartment '{self.compartment_name}' was replaced on disk; reopen Inspector."
                    )
                )
                return f"Compartment '{self.compartment_name}' was replaced on disk"
            self._backend = comp.secrets_backend
        except CompartmentError:
            self._backend = "plaintext"

        kr = detect_keyring_status()
        hint = self.query_one("#secrets-hint", Static)
        mig_btn = self.query_one("#btn-migrate-secrets", Button)
        if self._backend == "keyring":
            kr_note = "ready" if kr.ready else ("LOCKED" if kr.locked else "unavailable")
            hint.update(
                f"Backend: Encrypted Keyring (Secret Service: {kr_note}) — delivered via anonymous "
                "memfd descriptor (no plaintext secrets.env on disk)."
            )
            mig_btn.label = "Migrate to Plaintext"
        else:
            hint.update(
                "Backend: Plaintext secrets.env (0600) — delivered via anonymous memfd descriptor. "
                "Migrate to Encrypted Keyring when Secret Service is available."
            )
            mig_btn.label = "Migrate to Keyring"
        mig_btn.refresh(layout=True)

        table = self.query_one("#secrets-table", DataTable)
        prev_row = table.cursor_row

        load_error: str | None = None
        try:
            self._keys = list_compartment_secret_keys(
                self.compartment_name,
                base_dir=self.ctx.base_dir,
            )
        except CompartmentError as e:
            self._keys = []
            load_error = sanitize_terminal_text(str(e))
            self.post_message(InspectorStatus(f"Error: {load_error}"))

        self._revealed.intersection_update(self._keys)

        values: dict[str, str] = {}
        if self._revealed and load_error is None:
            try:
                values = load_compartment_secrets(
                    self.compartment_name,
                    base_dir=self.ctx.base_dir,
                    keys=sorted(self._revealed),
                )
            except CompartmentError as e:
                load_error = sanitize_terminal_text(str(e))
                self._revealed.clear()
                self.post_message(InspectorStatus(f"Error: {load_error}"))

        table.clear()
        for key in self._keys:
            raw_display = values.get(key, "••••••••") if key in self._revealed else "••••••••"
            table.add_row(
                Text(sanitize_terminal_text(key)),
                Text(sanitize_terminal_text(raw_display)),
                key=key,
            )

        if self._keys and prev_row is not None and 0 <= prev_row < len(self._keys):
            table.move_cursor(row=prev_row)
        return load_error

    @on(Button.Pressed, "#btn-toggle-reveal-secret")
    def _on_toggle_reveal(self) -> None:
        table = self.query_one("#secrets-table", DataTable)
        if not self._keys or table.cursor_row is None or table.cursor_row >= len(self._keys):
            self.post_message(InspectorStatus("No secret selected"))
            return
        key = self._keys[table.cursor_row]
        if key in self._revealed:
            self._revealed.remove(key)
            err = self.render_secrets()
            if err is None:
                self.post_message(InspectorStatus(f"Hid secret '{key}'"))
        else:
            self._revealed.add(key)
            err = self.render_secrets()
            if err is None:
                self.post_message(InspectorStatus(f"Revealed secret '{key}'"))

    @on(Button.Pressed, "#btn-add-secret")
    def _on_add_secret(self) -> None:
        def _handle(result: dict[str, Any] | None) -> None:
            if not result:
                return
            key = result["key"]
            if result.get("from_env"):
                host_var = result.get("host_var") or key
                value = os.environ.get(host_var)
                if not value:
                    self.post_message(
                        InspectorStatus(
                            f"Error: Host env var '{sanitize_terminal_text(host_var)}' is not set or empty"
                        )
                    )
                    return
            else:
                value = result["value"]

            def _commit_secret() -> None:
                try:
                    set_compartment_secret(
                        self.compartment_name,
                        key,
                        value,
                        base_dir=self.ctx.base_dir,
                        expected_media_id=self._media_id,
                    )
                except CompartmentError as e:
                    self.post_message(InspectorStatus(f"Error: {sanitize_terminal_text(str(e))}"))
                    return

                self.render_secrets()
                self.post_message(RestartRequired())
                label = "encrypted keyring" if self._backend == "keyring" else "0600"
                self.post_message(
                    InspectorStatus(f"Saved secret '{sanitize_terminal_text(key)}' ({label})")
                )

            try:
                live_comp = load_compartment(
                    self.compartment_name, base_dir=self.ctx.base_dir
                )
            except CompartmentError as e:
                self.post_message(
                    InspectorStatus(f"Error: {sanitize_terminal_text(str(e))}")
                )
                return

            same_compartment = not self._media_id or live_comp.media_id == self._media_id
            if same_compartment and live_comp.secrets_backend == "plaintext":
                try:
                    existing_keys = list_compartment_secret_keys(
                        self.compartment_name, base_dir=self.ctx.base_dir
                    )
                except CompartmentError as e:
                    self.post_message(
                        InspectorStatus(f"Error: {sanitize_terminal_text(str(e))}")
                    )
                    return
                if not existing_keys:
                    kr = detect_keyring_status()
                    note = (
                        f"No unlocked encrypted keyring is active for '{sanitize_terminal_text(self.compartment_name)}' "
                        f"({sanitize_terminal_text(kr.reason)}).\n\n"
                        f"Store '{sanitize_terminal_text(key)}' unencrypted in mode 0600 secrets.env on disk?"
                    )
                    self.app.push_screen(
                        ConfirmActionModal(
                            "Store Secret in Plaintext (0600)?",
                            note,
                            confirm_label="Store Plaintext",
                            confirm_variant="warning",
                        ),
                        lambda ok: _commit_secret() if ok else None,
                    )
                    return

            _commit_secret()

        self.app.push_screen(SetSecretModal(), _handle)

    @on(Button.Pressed, "#btn-migrate-secrets")
    def _on_migrate_secrets(self) -> None:
        target = "plaintext" if self._backend == "keyring" else "keyring"
        note = (
            "Migrate secrets to the host encrypted Secret Service keyring? "
            "Readback is verified before removing plaintext secrets.env. "
            "Prior backups may still contain plaintext copies."
            if target == "keyring"
            else "Migrate secrets back to plaintext secrets.env (mode 0600)? "
            "Readback is verified before clearing keyring entries."
        )

        def _confirm(ok: bool) -> None:
            if not ok:
                return
            try:
                keys = migrate_compartment_secrets(
                    self.compartment_name,
                    target,
                    base_dir=self.ctx.base_dir,
                    expected_media_id=self._media_id,
                )
            except CompartmentError as e:
                self.post_message(InspectorStatus(f"Error: {sanitize_terminal_text(str(e))}"))
                return
            self._revealed.clear()
            self.render_secrets()
            self.post_message(
                InspectorStatus(f"Migrated {len(keys)} secret(s) to {target} backend")
            )

        self.app.push_screen(
            ConfirmActionModal(
                f"Migrate Secrets to {target.title()}?",
                note,
                confirm_label="Migrate",
            ),
            _confirm,
        )

    @on(Button.Pressed, "#btn-remove-secret")
    def _on_remove_secret(self) -> None:
        table = self.query_one("#secrets-table", DataTable)
        if not self._keys or table.cursor_row is None or table.cursor_row >= len(self._keys):
            self.post_message(InspectorStatus("No secret selected"))
            return
        key = self._keys[table.cursor_row]

        def _confirm(ok: bool) -> None:
            if not ok:
                return
            try:
                remove_compartment_secret(
                    self.compartment_name,
                    key,
                    base_dir=self.ctx.base_dir,
                    expected_media_id=self._media_id,
                )
            except CompartmentError as e:
                self.post_message(InspectorStatus(f"Error: {sanitize_terminal_text(str(e))}"))
                return
            self._revealed.discard(key)
            self.render_secrets()
            self.post_message(RestartRequired())
            self.post_message(InspectorStatus(f"Removed secret '{key}'"))

        self.app.push_screen(
            ConfirmActionModal(
                f"Remove Secret '{key}'?",
                f"Delete secret '{key}' from compartment '{self.compartment_name}'?",
                confirm_label="Remove",
            ),
            _confirm,
        )
