"""Self-contained, model-driven Overlays tab widget (#21)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING

from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.widgets import Button, Static

from bui.core.model import OverlayConfig
from bui.tui.ui.ids import css
from bui.tui.ui.messages import ConfigChanged, EditorStatus, HomeOverlayRemoved
from bui.tui.ui.widgets import OverlayItem
import bui.tui.ui.ids as ids

if TYPE_CHECKING:
    from bui.core.model import SandboxConfig

log = logging.getLogger(__name__)


class OverlaysTab(Vertical):
    """Model-driven tab for configuring tmpfs, volatile, and persistent overlays."""

    def __init__(self, config: SandboxConfig, **kwargs) -> None:
        super().__init__(**kwargs)
        self._config = config

    def set_config(self, config: SandboxConfig) -> None:
        self._config = config

    def compose(self) -> ComposeResult:
        with Vertical(id="overlays-tab-content"):
            home = str(Path.home())
            yield Static(
                "Click mode button to cycle: tmpfs → overlay → persist\n\n"
                "  tmpfs      Empty writable directory (no source needed)\n"
                "  overlay    Writable layer on existing dir, changes in RAM\n"
                "  persist    Writable layer on existing dir, changes saved to disk\n\n"
                "Examples:\n"
                f"  tmpfs, mount={home} → isolated home, starts empty\n"
                "  overlay, source=/etc, mount=/etc → writable /etc, real files as base",
                id="overlay-hint",
            )
            yield Button("+ Add Overlay", id="add-overlay-btn", variant="success")
            with Horizontal(id="overlay-header", classes="hidden"):
                yield Static("Mode", classes="overlay-header-mode")
                yield Static("Source (real directory)", classes="overlay-header-src")
                yield Static("", classes="overlay-header-arrow")
                yield Static("Mount point (in sandbox)", classes="overlay-header-dest")
                yield Static("Write dir (persistent only)", classes="overlay-header-write")
                yield Static("", classes="overlay-header-remove")
            yield VerticalScroll(id="overlays-list")

    def _update_header_visibility(self) -> None:
        try:
            header = self.query_one(css(ids.OVERLAY_HEADER))
            if self._config.overlays:
                header.remove_class("hidden")
            else:
                header.add_class("hidden")
        except NoMatches:
            pass

    def _on_item_updated(self) -> None:
        self.post_message(ConfigChanged())

    def _remove_overlay(self, item: OverlayItem) -> None:
        if item.overlay not in self._config.overlays:
            return
        overlay = item.overlay
        self._config.overlays.remove(overlay)
        item.remove()
        self._update_header_visibility()

        if not overlay.source and (overlay.dest == "/root" or overlay.dest.startswith("/home/")):
            if self._config.environment.custom_env_vars.get("HOME") == overlay.dest:
                del self._config.environment.custom_env_vars["HOME"]
            self.post_message(HomeOverlayRemoved(overlay.dest))

        self.post_message(ConfigChanged())
        self.post_message(EditorStatus("Overlay removed"))

    def sync_from_config(self) -> None:
        """Rebuild the overlay rows directly from ``config.overlays``."""
        try:
            overlays_list = self.query_one(css(ids.OVERLAYS_LIST), VerticalScroll)
            for item in list(overlays_list.query(OverlayItem)):
                item.remove()
            for ov in self._config.overlays:
                overlays_list.mount(OverlayItem(ov, self._on_item_updated, self._remove_overlay))
            self._update_header_visibility()
        except NoMatches:
            log.debug("overlays-list not found during sync")

    def add_overlay(self) -> None:
        """Append a new empty tmpfs overlay to the model and mount its row."""
        overlay = OverlayConfig(source="", dest="", mode="tmpfs")
        self._config.overlays.append(overlay)
        try:
            overlays_list = self.query_one(css(ids.OVERLAYS_LIST), VerticalScroll)
            overlays_list.mount(OverlayItem(overlay, self._on_item_updated, self._remove_overlay))
            self._update_header_visibility()
        except NoMatches:
            log.debug("overlays-list not found when adding overlay")
        self.post_message(ConfigChanged())

    def apply_home_overlay_toggle(self, enabled: bool) -> None:
        """Add or remove the managed ephemeral home overlay synchronized with SandboxTab."""
        uid = self._config.user.uid
        username = self._config.user.username
        if uid == 0:
            dest = "/root"
        elif username:
            dest = f"/home/{username}"
        else:
            return

        try:
            overlays_list = self.query_one(css(ids.OVERLAYS_LIST), VerticalScroll)
        except NoMatches:
            overlays_list = None

        if enabled:
            if not any(ov.dest == dest for ov in self._config.overlays):
                overlay = OverlayConfig(source="", dest=dest, mode="tmpfs")
                self._config.overlays.append(overlay)
                if overlays_list is not None:
                    overlays_list.mount(
                        OverlayItem(overlay, self._on_item_updated, self._remove_overlay)
                    )
                self._update_header_visibility()
            self._config.environment.custom_env_vars["HOME"] = dest
        else:
            for ov in list(self._config.overlays):
                if ov.dest == dest or (ov.dest.startswith("/home/") and not ov.source):
                    self._config.overlays.remove(ov)
                    if overlays_list is not None:
                        for item in overlays_list.query(OverlayItem):
                            if item.overlay is ov:
                                item.remove()
                                break
                    break
            home_val = self._config.environment.custom_env_vars.get("HOME")
            if home_val == dest or (home_val and home_val.startswith("/home/")):
                del self._config.environment.custom_env_vars["HOME"]
            self._update_header_visibility()

        self.post_message(ConfigChanged())

    @on(Button.Pressed, css(ids.ADD_OVERLAY_BTN))
    def _on_add_overlay(self) -> None:
        self.add_overlay()
