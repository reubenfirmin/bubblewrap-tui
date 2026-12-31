"""Main TUI application for bui (profile editor and ad-hoc sandbox configuration)."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import TYPE_CHECKING

from rich.text import Text
from textual import events, on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal
from textual.css.query import NoMatches
from textual.reactive import reactive
from textual.screen import Screen
from textual.widgets import Button, Label, Static, Tabs

from bui.core.executable_bind import bind_command_executable
from bui.core.model import BoundDirectory, SandboxConfig
from bui.core.model.groups import QUICK_SHORTCUTS
from bui.core.profiles import BUI_PROFILES_DIR
from bui.tui.profile_manager import ProfileManager
from bui.tui.ui import EditorStatus, ProfileEditorTabs
from bui.tui.ui.ids import css
from bui.tui.ui.modals import LoadProfileModal, SaveProfileModal
from bui.tui.ui.responsive import COMPACT_UI_WIDTH, CompactScreenMixin
import bui.tui.ui.ids as ids

if TYPE_CHECKING:
    from bui.core.launch import LaunchOverrides

log = logging.getLogger(__name__)
_LOGGING_CONFIGURED = False


def _get_log_path() -> Path:
    """Get the log file path using XDG Base Directory spec."""
    from bui.core.paths import get_log_file_path

    log_file = get_log_file_path()
    log_dir = log_file.parent
    log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(log_dir, 0o700)
    except OSError:
        pass
    fd = os.open(
        str(log_file),
        os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    return log_file


def _configure_tui_logging() -> None:
    """Configure private file logging for the ``bui`` package lazily on TUI startup.

    Avoids touching the filesystem or mutating the root logger at module import time.
    """
    global _LOGGING_CONFIGURED
    if _LOGGING_CONFIGURED:
        return
    _LOGGING_CONFIGURED = True
    try:
        log_path = _get_log_path()
        handler = logging.FileHandler(str(log_path))
    except OSError:
        return
    level = logging.DEBUG if os.environ.get("BUI_DEBUG") == "1" else logging.WARNING
    handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
    bui_logger = logging.getLogger("bui")
    bui_logger.setLevel(level)
    bui_logger.addHandler(handler)


# Load CSS from package resource file (also shared with PolicyEditorModal)
APP_CSS = (Path(__file__).parent / "ui" / "styles.css").read_text(encoding="utf-8")


class BubblewrapTUI(CompactScreenMixin, App):
    """Thin orchestrator TUI composing ``ProfileEditorTabs``, header, and footer."""

    TITLE = "Bubblewrap TUI"
    ENABLE_COMMAND_PALETTE = False
    CSS = APP_CSS

    BINDINGS = [
        Binding("enter", "execute", "Execute", show=True),
        Binding("ctrl+s", "save_profile", "Save", show=True),
        Binding("escape", "cancel", "Cancel", show=True),
        Binding("a", "add_directory", "Add Dir", show=True),
    ]

    config: reactive[SandboxConfig] = reactive(SandboxConfig, recompose=False)

    def __init__(
        self,
        command: list[str] | None = None,
        version: str = "0.0",
        config: SandboxConfig | None = None,
        *,
        edit_only: bool = False,
        profile_name: str | None = None,
        profiles_dir: Path | None = None,
        launch_overrides: LaunchOverrides | None = None,
    ) -> None:
        super().__init__()
        _configure_tui_logging()
        self.version = version
        self._edit_only = edit_only
        self._profile_name = profile_name
        self._profiles_dir = profiles_dir if profiles_dir is not None else BUI_PROFILES_DIR
        self._profile_manager: ProfileManager | None = None
        self._execute_command = False
        self._mounted = False

        effective_cmd = list(command) if command else ["/bin/bash"]

        if config is not None:
            self.config = config
            self._loaded_from_profile = True
        else:
            self.config = SandboxConfig(command=effective_cmd)
            self._init_quick_shortcuts_bound_dirs()
            if not edit_only:
                bind_command_executable(self.config)
            self.config.environment.keep_env_vars = {
                var for var in ("TERM", "COLORTERM", "LANG") if var in os.environ
            }
            self.config.environment.custom_env_vars = {
                "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
            }
            self._loaded_from_profile = False

        self._has_launch_overrides = launch_overrides is not None
        if launch_overrides is not None:
            from bui.core.launch import apply_ephemeral_launch_overrides

            apply_ephemeral_launch_overrides(self.config, launch_overrides)

    def _init_quick_shortcuts_bound_dirs(self) -> None:
        """Initialize bound_dirs with default-checked quick shortcuts."""
        for field in QUICK_SHORTCUTS:
            path = getattr(field, "shortcut_path", None)
            if path is None or not path.exists():
                continue

            if field.name in ("bind_usr", "bind_bin", "bind_lib", "bind_lib64", "bind_sbin"):
                enabled = field.default
            elif field.name in ("bind_etc", "bind_user_config"):
                enabled = False
            else:
                enabled = field.default

            if not enabled:
                continue

            resolved = path.resolve()
            if any(bd.path.resolve() == resolved for bd in self.config.bound_dirs):
                continue

            self.config.bound_dirs.append(BoundDirectory(path=path, readonly=True))

    @property
    def editor(self) -> ProfileEditorTabs:
        return self.query_one("#profile-editor", ProfileEditorTabs)

    def _header_title_text(self) -> str:
        from bui.core.fileutils import sanitize_terminal_text

        if self._edit_only:
            label = sanitize_terminal_text(self._profile_name or "New Policy")
            return f"bui policy — {label}"
        return f"bui - {sanitize_terminal_text(' '.join(self.config.command))}"

    def compose(self) -> ComposeResult:
        with Container(id="bui-app-root"):
            yield Horizontal(
                Label(Text(self._header_title_text(), no_wrap=True, overflow="ellipsis"), id="header-title"),
                Button("Load", id="load-profile-btn", variant="default"),
                Button("Save", id="save-profile-btn", variant="default"),
                id="header-container",
            )

            yield ProfileEditorTabs(
                self.config,
                version=self.version,
                initial_tab="dirs-tab",
                id="profile-editor",
            )

            if self._edit_only:
                yield Horizontal(
                    Static("", id="status-bar"),
                    Button("Save [Ctrl+S]", id="footer-save-btn", variant="success"),
                    Button("Close [Esc]", id="cancel-btn", variant="default"),
                    id="footer-buttons",
                )
            else:
                yield Horizontal(
                    Static("", id="status-bar"),
                    Button("Execute [Enter]", id="execute-btn", variant="success"),
                    Button("Cancel [Esc]", id="cancel-btn", variant="error"),
                    id="footer-buttons",
                )

    # =========================================================================
    # Status, Preview, and Sync Delegation
    # =========================================================================

    def _set_status(self, message: str, *, is_error: bool = False) -> None:
        from bui.core.fileutils import sanitize_terminal_text

        try:
            bar = self.query_one(css(ids.STATUS_BAR), Static)
            bar.update(Text(sanitize_terminal_text(message, preserve_newlines=True)))
            if is_error or message.startswith(("Error:", "Cannot save:", "Blocked:")):
                bar.add_class("status-error")
            else:
                bar.remove_class("status-error")
        except NoMatches:
            log.debug("Status bar not found when setting: %s", message)

    @on(EditorStatus)
    def _on_editor_status(self, event: EditorStatus) -> None:
        self._set_status(event.text, is_error=event.is_error)

    def _sync_ui_from_config(self) -> None:
        self.editor.sync_from_config()

    def _sync_config_from_ui(self) -> None:
        self.editor.sync_to_config()

    def _update_preview(self) -> None:
        self.editor.update_preview()

    def _update_security_warning(self) -> None:
        self.editor.update_security_warning()

    def _validate_config_for_execute(self, *, for_save: bool = False) -> str | None:
        return self.editor.validate_config(for_save=for_save)

    # =========================================================================
    # Actions & Footer Buttons
    # =========================================================================

    def action_add_directory(self) -> None:
        self.editor.directories_tab.add_selected_directory()

    def action_execute(self) -> None:
        if self._edit_only:
            return
        self._sync_config_from_ui()
        error = self._validate_config_for_execute()
        if error:
            self._set_status(f"Error: {error}", is_error=True)
            return
        self._execute_command = True
        self.exit()

    def action_cancel(self) -> None:
        self._execute_command = False
        self.exit()

    def action_save_profile(self) -> None:
        self.push_screen(
            SaveProfileModal(initial_name=self._profile_name or ""),
            self._on_save_profile_result,
        )

    @on(Button.Pressed, css(ids.EXECUTE_BTN))
    def _on_execute_pressed(self) -> None:
        self.action_execute()

    @on(Button.Pressed, css(ids.CANCEL_BTN))
    def _on_cancel_pressed(self) -> None:
        self.action_cancel()

    @on(Button.Pressed, "#load-profile-btn")
    def _on_load_profile_pressed(self) -> None:
        self.push_screen(
            LoadProfileModal(profiles_dir=self._profiles_dir),
            self._on_profile_modal_result,
        )

    @on(Button.Pressed, "#save-profile-btn")
    def _on_save_profile_pressed(self) -> None:
        self.action_save_profile()

    @on(Button.Pressed, "#footer-save-btn")
    def _on_footer_save_pressed(self) -> None:
        self.action_save_profile()

    # =========================================================================
    # Profile Management
    # =========================================================================

    def _get_profile_manager(self) -> ProfileManager:
        if self._profile_manager is None:
            self._profile_manager = ProfileManager(
                app=self,
                get_config=lambda: self.config,
                set_config=self._set_config,
                on_status=self._set_status,
                on_config_loaded=self._on_profile_loaded,
                profiles_dir=self._profiles_dir,
            )
        return self._profile_manager

    def _on_profile_modal_result(self, profile_path: Path | None) -> None:
        if profile_path:
            self._profile_name = profile_path.stem
            self._get_profile_manager().load_profile(profile_path)
            if self._edit_only:
                try:
                    self.query_one("#header-title", Label).update(
                        Text(self._header_title_text(), no_wrap=True, overflow="ellipsis")
                    )
                except NoMatches:
                    pass

    def _on_save_profile_result(self, name: str | None) -> None:
        if not name:
            return
        self._sync_config_from_ui()
        error = self._validate_config_for_execute(for_save=True)
        if error:
            self._set_status(f"Cannot save: {error}", is_error=True)
            return
        if not self._get_profile_manager().save_profile(name, lambda: None):
            return
        self._profile_name = name
        if self._edit_only:
            try:
                self.query_one("#header-title", Label).update(
                    Text(self._header_title_text(), no_wrap=True, overflow="ellipsis")
                )
            except NoMatches:
                pass

    def _set_config(self, config: SandboxConfig) -> None:
        self.config = config
        if self._mounted:
            self.editor.set_config(config)

    def _on_profile_loaded(self) -> None:
        if not self._mounted:
            self.call_later(self._on_profile_loaded)
            return
        self.editor.sync_shortcuts_from_bound_dirs()
        self.editor.sync_from_config()

    # =========================================================================
    # Lifecycle & Responsive Layout (#17)
    # =========================================================================

    def push_screen(self, screen, callback=None, wait_for_dismiss=False):
        self._apply_compact_to_screen(screen)
        return super().push_screen(screen, callback=callback, wait_for_dismiss=wait_for_dismiss)

    def _apply_responsive_layout(
        self,
        width: int | None = None,
        height: int | None = None,
    ) -> None:
        if not self._mounted:
            return
        w = width if width is not None else self.size.width
        h = height if height is not None else self.size.height
        self._sync_compact_class(w)
        self.editor.apply_responsive_layout(w, h)

    def on_mount(self) -> None:
        self._mounted = True
        self._sync_compact_class()
        if (self._loaded_from_profile or self._has_launch_overrides) and self.config.bound_dirs:
            self.editor.sync_shortcuts_from_bound_dirs()
        self.editor.sync_from_config()
        try:
            self.query_one("#config-tabs").query_one(Tabs).focus()
        except NoMatches:
            pass
        self.call_after_refresh(self._apply_responsive_layout)

    @on(events.Resize)
    def handle_resize(self, event: events.Resize) -> None:
        self._apply_responsive_layout(event.size.width, event.size.height)
