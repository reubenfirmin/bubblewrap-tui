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
    list_compartment_secret_keys,
    load_compartment_secrets,
    remove_compartment_secret,
    set_compartment_secret,
)
from bui.manager.inspector_modals import SetSecretModal
from bui.manager.modals import ConfirmActionModal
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

    @property
    def manager_app(self) -> CompartmentManagerApp:
        return self.app  # type: ignore[return-value]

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
            yield Button("Remove Selected", id="btn-remove-secret", variant="error")

    def on_mount(self) -> None:
        self.query_one("#secrets-table", DataTable).add_columns("Variable", "Value")

    def render_secrets(self) -> None:
        table = self.query_one("#secrets-table", DataTable)
        prev_row = table.cursor_row

        try:
            self._keys = list_compartment_secret_keys(
                self.compartment_name,
                base_dir=self.manager_app.base_dir,
            )
            values = (
                load_compartment_secrets(
                    self.compartment_name,
                    base_dir=self.manager_app.base_dir,
                )
                if self._revealed
                else {}
            )
        except CompartmentError:
            self._keys = []
            values = {}

        self._revealed.intersection_update(self._keys)

        table.clear()
        for key in self._keys:
            display = values.get(key, "••••••••") if key in self._revealed else "••••••••"
            table.add_row(Text(key), Text(display), key=key)

        if self._keys and prev_row is not None and 0 <= prev_row < len(self._keys):
            table.move_cursor(row=prev_row)

    @on(Button.Pressed, "#btn-toggle-reveal-secret")
    def _on_toggle_reveal(self) -> None:
        table = self.query_one("#secrets-table", DataTable)
        if not self._keys or table.cursor_row is None or table.cursor_row >= len(self._keys):
            self.post_message(InspectorStatus("No secret selected"))
            return
        key = self._keys[table.cursor_row]
        if key in self._revealed:
            self._revealed.remove(key)
            self.render_secrets()
            self.post_message(InspectorStatus(f"Hid secret '{key}'"))
        else:
            self._revealed.add(key)
            self.render_secrets()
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
                        InspectorStatus(f"Error: Host env var '{host_var}' is not set or empty")
                    )
                    return
            else:
                value = result["value"]

            try:
                set_compartment_secret(
                    self.compartment_name,
                    key,
                    value,
                    base_dir=self.manager_app.base_dir,
                )
            except CompartmentError as e:
                self.post_message(InspectorStatus(f"Error: {e}"))
                return

            self.render_secrets()
            self.post_message(RestartRequired())
            self.post_message(InspectorStatus(f"Saved secret '{key}' (0600)"))

        self.app.push_screen(SetSecretModal(), _handle)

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
                    base_dir=self.manager_app.base_dir,
                )
            except CompartmentError as e:
                self.post_message(InspectorStatus(f"Error: {e}"))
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
