"""Lightweight shared ``BaseFormModal`` for Manager modal dialogs (#276)."""

from __future__ import annotations

from typing import Any, Generic, TypeVar

from rich.text import Text
from textual import on
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from bui.core.fileutils import sanitize_terminal_text

T = TypeVar("T")


class BaseFormModal(ModalScreen[T], Generic[T]):
    """Shared modal base providing Escape/Cancel, initial focus, and inline error helpers."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    cancel_result: Any = None
    cancel_button_id: str = ""
    submit_button_id: str = ""
    error_widget_id: str = ""
    initial_focus_id: str = ""

    def on_mount(self) -> None:
        if self.initial_focus_id:
            try:
                self.query_one(f"#{self.initial_focus_id}").focus()
            except NoMatches:
                pass

    def action_cancel(self) -> None:
        self.dismiss(self.cancel_result)

    def show_error(self, message: str) -> None:
        if not self.error_widget_id:
            return
        try:
            err = self.query_one(f"#{self.error_widget_id}", Static)
            err.remove_class("hidden")
            err.update(Text(sanitize_terminal_text(message, preserve_newlines=True)))
        except NoMatches:
            pass

    def clear_error(self, *, hide: bool = False) -> None:
        if not self.error_widget_id:
            return
        try:
            err = self.query_one(f"#{self.error_widget_id}", Static)
            err.update("")
            if hide:
                err.add_class("hidden")
        except NoMatches:
            pass

    def _submit(self) -> None:
        """Override in subclasses to validate inputs and dismiss with a result."""

    @on(Button.Pressed)
    def _on_base_form_button_pressed(self, event: Button.Pressed) -> None:
        btn_id = event.button.id
        if self.cancel_button_id and btn_id == self.cancel_button_id:
            event.stop()
            self.action_cancel()
        elif self.submit_button_id and btn_id == self.submit_button_id:
            event.stop()
            self._submit()
