"""Self-contained Directories tab widget for ProfileEditorTabs."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING

from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.widgets import Button, Checkbox, Input, Label, Static

from bui.core.model import BoundDirectory, groups
from bui.core.model.groups import QUICK_SHORTCUT_BY_CHECKBOX_ID, QUICK_SHORTCUTS
from bui.tui.ui.field_sync import (
    sync_field_from_ui,
    sync_field_to_ui,
    sync_section_from_ui,
    sync_section_to_ui,
)
from bui.tui.ui.ids import css
from bui.tui.ui.messages import ConfigChanged, EditorStatus
from bui.tui.ui.widgets import BoundDirItem, FilteredDirectoryTree, OptionCard
import bui.tui.ui.ids as ids

if TYPE_CHECKING:
    from bui.core.model import SandboxConfig

log = logging.getLogger(__name__)


class DirectoriesTab(Vertical):
    """Self-contained tab for browsing host directories and managing bind mounts."""

    def __init__(self, config: SandboxConfig, **kwargs) -> None:
        super().__init__(**kwargs)
        self._config = config
        self._synced: bool = False

    def set_config(self, config: SandboxConfig) -> None:
        self._config = config

    def compose(self) -> ComposeResult:
        yield Static(
            "Files and directories listed here will be accessible inside the sandbox.",
            id="dirs-hint",
        )
        yield Static("", id="dirs-error", classes="dirs-error hidden", markup=False)
        with Horizontal(id="dirs-tab-content"):
            with Vertical(id="dir-browser-container"):
                yield Label("Browser")
                with Horizontal(id="dir-nav-buttons"):
                    yield Button("..", id="parent-dir-btn")
                    yield Button("Add Selected (a)", id="add-dir-btn", variant="primary")
                yield FilteredDirectoryTree(Path.cwd(), id="dir-tree")
                with Horizontal(id="path-input-row"):
                    yield Input(placeholder="/path/to/add", id="path-input")
                    yield Button("+", id="add-path-btn", variant="success")
                with VerticalScroll(id="quick-shortcuts-section"):
                    yield Label("Quick Shortcuts", classes="section-label")
                    for field in QUICK_SHORTCUTS:
                        path = getattr(field, "shortcut_path", None)
                        default = False if (path and not path.exists()) else field.default
                        yield OptionCard(field, default=default)
            with Vertical(id="bound-dirs-container"):
                yield Label("Bound Paths (click ro/rw to toggle)")
                yield VerticalScroll(
                    *[
                        BoundDirItem(bd, self._on_item_updated, self._remove_bound_dir)
                        for bd in self._config.bound_dirs
                    ],
                    id="bound-dirs-list",
                )

    def _is_path_already_bound(self, path: Path) -> bool:
        resolved = path.resolve()
        return any(bd.path.resolve() == resolved for bd in self._config.bound_dirs)

    def _check_vfs_conflict(self, path: Path) -> str | None:
        resolved = path.resolve()
        if resolved == Path("/proc") and self._config.vfs.mount_proc:
            return "/proc is already mounted via Virtual Filesystems"
        if resolved == Path("/tmp") and self._config.vfs.mount_tmp:
            return "/tmp is already mounted via Virtual Filesystems"
        return None

    def _show_error(self, message: str, *, mark_input: bool = False) -> None:
        """Display a prominent refusal/validation banner in the Directories tab (#321)."""
        try:
            err = self.query_one("#dirs-error", Static)
            err.update(message)
            err.remove_class("hidden")
        except NoMatches:
            pass
        if mark_input:
            try:
                self.query_one(css(ids.PATH_INPUT), Input).add_class("input-error")
            except NoMatches:
                pass
        self.post_message(EditorStatus(message, is_error=True))

    def _clear_error(self) -> None:
        """Hide any inline Directories tab refusal banner and clear input error styling."""
        try:
            err = self.query_one("#dirs-error", Static)
            err.update("")
            err.add_class("hidden")
        except NoMatches:
            pass
        try:
            self.query_one(css(ids.PATH_INPUT), Input).remove_class("input-error")
        except NoMatches:
            pass

    def _on_item_updated(self) -> None:
        self.post_message(ConfigChanged())

    def _remove_bound_dir(self, item: BoundDirItem) -> None:
        if item.bound_dir not in self._config.bound_dirs:
            return
        removed_path = item.bound_dir.path
        resolved = removed_path.resolve()
        self._config.bound_dirs.remove(item.bound_dir)
        item.remove()
        self._clear_error()

        # Keep quick shortcut checkbox in sync if the removed path matches one
        for field in QUICK_SHORTCUTS:
            shortcut_path = getattr(field, "shortcut_path", None)
            if shortcut_path is not None and shortcut_path.exists() and shortcut_path.resolve() == resolved:
                if field.name == "bind_user_config":
                    self._config.desktop.bind_user_config = False
                elif field.name:
                    setattr(self._config.system_paths, field.name, False)
                try:
                    cb = self.query_one(f"#{field.widget_id}", Checkbox)
                    with cb.prevent(Checkbox.Changed):
                        cb.value = False
                except NoMatches:
                    pass
                break

        self.post_message(ConfigChanged())
        self.post_message(EditorStatus(f"Removed: {removed_path}"))

    def _mount_bound_dir(self, bound_dir: BoundDirectory) -> None:
        try:
            dirs_list = self.query_one(css(ids.BOUND_DIRS_LIST), VerticalScroll)
            dirs_list.mount(BoundDirItem(bound_dir, self._on_item_updated, self._remove_bound_dir))
        except NoMatches:
            log.debug("bound-dirs-list not found when mounting item")

    def _apply_quick_shortcut(self, field, enabled: bool) -> None:
        path = getattr(field, "shortcut_path", None)
        if path is None or not path.exists():
            return
        resolved = path.resolve()
        if enabled:
            from bui.core.profiles import check_protected_bind_path

            blocked = check_protected_bind_path(resolved)
            if blocked:
                try:
                    cb = self.query_one(f"#{field.widget_id}", Checkbox)
                    with cb.prevent(Checkbox.Changed):
                        cb.value = False
                except NoMatches:
                    pass
                self._show_error(blocked)
                return
            if self._is_path_already_bound(path):
                return
            self._clear_error()
            bound_dir = BoundDirectory(path=path, readonly=True)
            self._config.bound_dirs.append(bound_dir)
            self._mount_bound_dir(bound_dir)
        else:
            try:
                dirs_list = self.query_one(css(ids.BOUND_DIRS_LIST), VerticalScroll)
            except NoMatches:
                dirs_list = None
            for bd in list(self._config.bound_dirs):
                if bd.path.resolve() == resolved:
                    self._config.bound_dirs.remove(bd)
                    if dirs_list is not None:
                        for item in dirs_list.query(BoundDirItem):
                            if item.bound_dir is bd:
                                item.remove()
                                break
                    break

    def sync_shortcuts_from_bound_dirs(self) -> None:
        """Derive quick shortcut flags from ``config.bound_dirs`` (inverse sync on profile load)."""
        bound_paths = {bd.path.resolve() for bd in self._config.bound_dirs}
        for field in QUICK_SHORTCUTS:
            shortcut_path = getattr(field, "shortcut_path", None)
            if shortcut_path is None:
                continue
            enabled = shortcut_path.resolve() in bound_paths
            if field.name == "bind_user_config":
                self._config.desktop.bind_user_config = enabled
            elif field.name:
                setattr(self._config.system_paths, field.name, enabled)

    def sync_from_config(self) -> None:
        """Sync quick shortcut checkboxes and bound directory list from config."""
        sync_section_to_ui(self, self._config.system_paths)
        sync_field_to_ui(self, self._config.desktop, groups.bind_user_config)

        # Ensure any enabled quick shortcuts exist in bound_dirs (avoid duplicates)
        for field in QUICK_SHORTCUTS:
            if field.name == "bind_user_config":
                enabled = self._config.desktop.bind_user_config
            elif field.name:
                enabled = bool(getattr(self._config.system_paths, field.name, False))
            else:
                enabled = False
            path = getattr(field, "shortcut_path", None)
            if enabled and path is not None and path.exists() and not self._is_path_already_bound(path):
                self._config.bound_dirs.append(BoundDirectory(path=path, readonly=True))

        try:
            dirs_list = self.query_one(css(ids.BOUND_DIRS_LIST), VerticalScroll)
            for item in list(dirs_list.query(BoundDirItem)):
                item.remove()
            for bd in self._config.bound_dirs:
                dirs_list.mount(BoundDirItem(bd, self._on_item_updated, self._remove_bound_dir))
        except NoMatches:
            log.debug("bound-dirs-list not found during sync")
        self._synced = True

    def sync_to_config(self) -> None:
        """Sync quick shortcut checkboxes into config."""
        sync_section_from_ui(self, self._config.system_paths)
        sync_field_from_ui(self, self._config.desktop, groups.bind_user_config)

    def set_compact_height(self, compact: bool) -> None:
        """Hide quick shortcuts on short terminals to prioritize the file picker."""
        try:
            shortcuts = self.query_one(css(ids.QUICK_SHORTCUTS_SECTION))
            if compact:
                shortcuts.add_class("hidden")
            else:
                shortcuts.remove_class("hidden")
        except NoMatches:
            pass

    def add_path_from_input(self) -> None:
        """Validate and add the path typed into ``#path-input``."""
        from bui.core.profiles import check_protected_bind_path

        try:
            path_input = self.query_one(css(ids.PATH_INPUT), Input)
        except NoMatches:
            return
        path_str = path_input.value.strip()
        if not path_str:
            return
        path = Path(path_str).expanduser().resolve()
        blocked = check_protected_bind_path(path)
        if blocked:
            self._show_error(blocked, mark_input=True)
            return
        if not path.exists():
            self._show_error(f"Path does not exist: {path}", mark_input=True)
            return
        if not path.is_dir():
            self._show_error(f"Not a directory: {path}", mark_input=True)
            return
        if self._is_path_already_bound(path):
            self._clear_error()
            self.post_message(EditorStatus(f"Already added: {path}"))
            return
        conflict = self._check_vfs_conflict(path)
        if conflict:
            self._show_error(conflict, mark_input=True)
            return
        self._clear_error()
        bound_dir = BoundDirectory(path=path, readonly=True)
        self._config.bound_dirs.append(bound_dir)
        self._mount_bound_dir(bound_dir)
        path_input.value = ""
        self.post_message(ConfigChanged())
        self.post_message(EditorStatus(f"Added: {path}"))

    def add_selected_directory(self) -> None:
        """Add the directory currently selected in ``#dir-tree``."""
        from bui.core.profiles import check_protected_bind_path

        try:
            tree = self.query_one(css(ids.DIR_TREE), FilteredDirectoryTree)
        except NoMatches:
            return
        if not (tree.cursor_node and tree.cursor_node.data):
            return
        data = tree.cursor_node.data
        path = data.path if hasattr(data, "path") else data
        if not (isinstance(path, Path) and path.is_dir()):
            return
        blocked = check_protected_bind_path(path.resolve())
        if blocked:
            self._show_error(blocked)
            return
        if self._is_path_already_bound(path):
            self._clear_error()
            self.post_message(EditorStatus(f"Already added: {path}"))
            return
        conflict = self._check_vfs_conflict(path)
        if conflict:
            self._show_error(conflict)
            return
        self._clear_error()
        bound_dir = BoundDirectory(path=path, readonly=True)
        self._config.bound_dirs.append(bound_dir)
        self._mount_bound_dir(bound_dir)
        self.post_message(ConfigChanged())
        self.post_message(EditorStatus(f"Added: {path}"))

    @on(Input.Changed, css(ids.PATH_INPUT))
    def _on_path_input_changed(self) -> None:
        self._clear_error()

    @on(Button.Pressed, css(ids.PARENT_DIR_BTN))
    def _on_parent_dir(self) -> None:
        self._clear_error()
        try:
            tree = self.query_one(css(ids.DIR_TREE), FilteredDirectoryTree)
            if tree.path.parent != tree.path:
                tree.path = tree.path.parent
        except NoMatches:
            pass

    @on(Button.Pressed, css(ids.ADD_DIR_BTN))
    def _on_add_dir(self) -> None:
        self.add_selected_directory()

    @on(Button.Pressed, css(ids.ADD_PATH_BTN))
    def _on_add_path(self) -> None:
        self.add_path_from_input()

    @on(Input.Submitted, css(ids.PATH_INPUT))
    def _on_path_submitted(self) -> None:
        self.add_path_from_input()

    @on(Checkbox.Changed)
    def _on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        event.stop()
        if not self._synced:
            return
        checkbox_id = event.checkbox.id
        if checkbox_id in QUICK_SHORTCUT_BY_CHECKBOX_ID:
            field = QUICK_SHORTCUT_BY_CHECKBOX_ID[checkbox_id]
            self._apply_quick_shortcut(field, event.value)
        self.sync_to_config()
        self.post_message(ConfigChanged())
