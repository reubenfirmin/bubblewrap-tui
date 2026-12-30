"""Self-contained, model-driven Environment tab widget (#20, #17)."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.widgets import Button, Static

from bui.core.environment import (
    get_all_env_var_names,
    get_system_env_vars,
    split_env_vars_into_columns,
)
from bui.tui.ui.ids import css
from bui.tui.ui.messages import ConfigChanged, EditorStatus
from bui.tui.ui.responsive import COMPACT_UI_WIDTH
from bui.tui.ui.widgets import AddEnvDialog, EnvVarItem
import bui.tui.ui.ids as ids

if TYPE_CHECKING:
    from bui.core.model import SandboxConfig

log = logging.getLogger(__name__)


def env_column_count_for_width(width: int) -> int:
    """Choose responsive column count for the environment variable grid."""
    if width < 72:
        return 1
    if width < COMPACT_UI_WIDTH:
        return 2
    if width < 150:
        return 3
    return 4


class EnvironmentTab(Vertical):
    """Model-driven environment variable editor with responsive column layout."""

    def __init__(self, config: SandboxConfig, *, num_columns: int = 3, **kwargs) -> None:
        super().__init__(**kwargs)
        self._config = config
        self._num_columns = max(1, min(4, num_columns))

    @property
    def num_columns(self) -> int:
        return self._num_columns

    def set_config(self, config: SandboxConfig) -> None:
        self._config = config

    def compose(self) -> ComposeResult:
        with Vertical(id="env-tab-content"):
            yield Static(
                "Sandbox will inherit all checked environment variables.",
                id="env-hint",
            )
            with Horizontal(id="env-buttons-row"):
                yield Button("+ Add Variables", id="add-env-btn", variant="success")
                yield Button("Clear Sandbox Env", id="toggle-clear-btn", variant="error")
                yield Button("Secrets: All Stored", id="toggle-secrets-delivery-btn", variant="default")
            with VerticalScroll(id="env-grid-scroll"):
                yield Horizontal(id="env-grid")

    def _model_env_entries(self) -> list[tuple[str, str]]:
        """Derive the ordered ``(name, value)`` list from ``config.environment``."""
        env_cfg = self._config.environment
        custom_entries = list(env_cfg.custom_env_vars.items())
        if env_cfg.clear_env:
            return custom_entries
        custom_names = set(env_cfg.custom_env_vars.keys())
        system_entries = [
            (name, val) for name, val in get_system_env_vars() if name not in custom_names
        ]
        return custom_entries + system_entries

    def _sync_button_state(self) -> None:
        try:
            btn = self.query_one(css(ids.TOGGLE_CLEAR_BTN), Button)
            grid_scroll = self.query_one(css(ids.ENV_GRID_SCROLL))
            has_explicit_custom = any(
                k != "PATH" for k in self._config.environment.custom_env_vars
            )
            if self._config.environment.clear_env:
                if has_explicit_custom:
                    grid_scroll.remove_class("hidden")
                else:
                    grid_scroll.add_class("hidden")
                btn.label = "Restore System Env"
                btn.variant = "primary"
            else:
                grid_scroll.remove_class("hidden")
                btn.label = "Clear Sandbox Env"
                btn.variant = "error"
            btn.refresh(layout=True)
        except NoMatches:
            log.debug("Environment button or grid scroll not found")
        try:
            sec_btn = self.query_one("#toggle-secrets-delivery-btn", Button)
            if getattr(self._config.environment, "secrets_delivery", "all") == "explicit":
                sec_btn.label = "Secrets: Explicit Only"
                sec_btn.variant = "warning"
            else:
                sec_btn.label = "Secrets: All Stored"
                sec_btn.variant = "default"
            sec_btn.refresh(layout=True)
        except NoMatches:
            pass

    def rebuild_grid(self) -> None:
        """Rebuild the responsive column grid from the environment model."""
        try:
            grid = self.query_one(css(ids.ENV_GRID), Horizontal)
        except NoMatches:
            return

        for child in list(grid.children):
            child.remove()

        all_vars = self._model_env_entries()
        col_buckets = split_env_vars_into_columns(all_vars, num_columns=self._num_columns)
        keep_set = self._config.environment.keep_env_vars
        custom_set = set(self._config.environment.custom_env_vars.keys())

        col_widgets = [
            Vertical(
                *[
                    EnvVarItem(
                        name,
                        value,
                        self._toggle_env_var,
                        keep=(name in keep_set or name in custom_set),
                    )
                    for name, value in bucket
                ],
                classes="env-column",
            )
            for bucket in col_buckets
        ]
        if col_widgets:
            grid.mount(*col_widgets)

    def sync_from_config(self) -> None:
        """Synchronize button state and variable grid from ``config.environment``."""
        self._sync_button_state()
        self.rebuild_grid()

    def set_column_count(self, num_columns: int) -> None:
        """Update responsive column count and reflow if changed."""
        clamped = max(1, min(4, num_columns))
        if clamped == self._num_columns:
            return
        self._num_columns = clamped
        self.rebuild_grid()

    def _toggle_env_var(self, name: str, keep: bool) -> None:
        env_cfg = self._config.environment
        is_custom = name in env_cfg.custom_env_vars
        if keep:
            env_cfg.keep_env_vars.add(name)
            env_cfg.unset_env_vars.discard(name)
        else:
            env_cfg.keep_env_vars.discard(name)
            if is_custom:
                del env_cfg.custom_env_vars[name]
            else:
                env_cfg.unset_env_vars.add(name)
        self.post_message(ConfigChanged())

    def toggle_clear_env(self) -> None:
        """Toggle between cleared sandbox environment and full host passthrough."""
        env_cfg = self._config.environment
        if not env_cfg.clear_env:
            env_cfg.clear_env = True
            custom_keys = set(env_cfg.custom_env_vars.keys())
            env_cfg.keep_env_vars = custom_keys
            self._sync_button_state()
            self.rebuild_grid()
            self.post_message(ConfigChanged())
            if custom_keys:
                self.post_message(
                    EditorStatus(f"Environment cleared (keeping {len(custom_keys)} custom var(s))")
                )
            else:
                self.post_message(EditorStatus("Sandbox environment cleared"))
        else:
            env_cfg.clear_env = False
            env_cfg.keep_env_vars = get_all_env_var_names() | set(env_cfg.custom_env_vars.keys())
            env_cfg.unset_env_vars.clear()
            self._sync_button_state()
            self.rebuild_grid()
            self.post_message(ConfigChanged())
            self.post_message(EditorStatus("System environment restored"))

    def _handle_add_env_result(self, pairs: list[tuple[str, str]] | None) -> None:
        if not pairs:
            return
        env_cfg = self._config.environment
        for name, value in pairs:
            env_cfg.custom_env_vars[name] = value
            env_cfg.keep_env_vars.add(name)
        if env_cfg.custom_env_vars:
            try:
                self.query_one(css(ids.ENV_GRID_SCROLL)).remove_class("hidden")
            except NoMatches:
                pass
        self.rebuild_grid()
        self.post_message(ConfigChanged())
        self.post_message(EditorStatus(f"Added {len(pairs)} variable(s)"))

    @on(Button.Pressed, css(ids.TOGGLE_CLEAR_BTN))
    def _on_toggle_clear(self) -> None:
        self.toggle_clear_env()

    @on(Button.Pressed, "#toggle-secrets-delivery-btn")
    def _on_toggle_secrets_delivery(self) -> None:
        env_cfg = self._config.environment
        if getattr(env_cfg, "secrets_delivery", "all") == "explicit":
            env_cfg.secrets_delivery = "all"
            msg = "Compartment secrets delivery: all stored secrets"
        else:
            env_cfg.secrets_delivery = "explicit"
            msg = "Compartment secrets delivery: explicit only (--secret KEY)"
        self._sync_button_state()
        self.post_message(ConfigChanged())
        self.post_message(EditorStatus(msg))

    @on(Button.Pressed, css(ids.ADD_ENV_BTN))
    def _on_add_env(self) -> None:
        self.app.push_screen(AddEnvDialog(), self._handle_add_env_result)
