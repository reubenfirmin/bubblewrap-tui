"""ConfigSyncManager: bidirectional UI ↔ Config synchronization."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, Callable

from textual.containers import VerticalScroll
from textual.css.query import NoMatches, WrongType
from textual.widgets import Button, Checkbox, Input, RadioSet

from bui.core.model import NetworkMode
from bui.tui.ui.ids import css
import bui.tui.ui.ids as ids

if TYPE_CHECKING:
    from textual.app import App

    from bui.core.model import SandboxConfig

log = logging.getLogger(__name__)


def _widget_type_for_field(field: Any) -> type[Checkbox | Input]:
    """Infer Textual widget type from a UIField's Python type."""
    return Checkbox if field.type_ == bool else Input


class ConfigSyncManager:
    """Manages bidirectional UI ↔ Config synchronization.

    This class handles the two-way binding between Textual UI widgets and the
    SandboxConfig model. It provides methods for:

    1. **UI → Config** (sync_config_from_ui): Read values from UI widgets and
       update the config model. Call this before saving a profile or executing.

    2. **Config → UI** (sync_ui_from_config): Read values from the config model
       and update UI widgets. Call this after loading a profile.

    3. **Inverse sync** (sync_shortcuts_from_bound_dirs): Derive UI state from
       data model. Used when bound_dirs is the source of truth (profile load).

    Widget caching is used to avoid repeated DOM queries. Call clear_cache()
    when widgets are remounted (e.g., after profile load triggers UI rebuild).

    Example usage:
        # After user edits UI, before saving:
        sync_manager.sync_config_from_ui()
        profile.save(config)

        # After loading a profile:
        sync_manager.clear_cache()
        sync_manager.sync_ui_from_config()
    """

    def __init__(self, app: App, config: Any) -> None:
        self.app = app
        self.config = config
        self._widget_cache: dict[str, Checkbox | Input] = {}

    def cache_widget(self, widget_id: str, widget: Checkbox | Input) -> None:
        """Cache a widget reference for fast lookup."""
        self._widget_cache[widget_id] = widget

    def get_widget(self, widget_id: str, widget_type: type) -> Checkbox | Input | None:
        """Get a widget by ID, using cache if available."""
        if widget_id in self._widget_cache:
            return self._widget_cache[widget_id]
        try:
            widget = self.app.query_one(f"#{widget_id}", widget_type)
            self._widget_cache[widget_id] = widget
            return widget
        except (NoMatches, WrongType):
            # Widget not found or wrong type (e.g., dev_mode uses Button, not Input)
            return None

    def sync_config_from_ui(self) -> None:
        """Read all UI widgets and update config.

        Note: Network filter fields (FilterList, PortList, FilterModeRadio) are
        skipped here because their UI-to-config sync uses shared mutable references
        and explicit callbacks rather than the sync loop.
        """
        for group in self.config.all_field_groups():
            for field in group.items:
                # Skip fields without UI widgets
                if not hasattr(field, 'widget_id') or not field.widget_id:
                    continue

                widget = self.get_widget(field.widget_id, _widget_type_for_field(field))
                if widget is None:
                    continue

                try:
                    value = widget.value

                    # Apply value transform if present (e.g., uid/gid validation)
                    if hasattr(field, 'value_transform') and field.value_transform:
                        transformed = field.value_transform(value)
                        if transformed is None:
                            widget.add_class("input-error")
                            continue  # Skip invalid values
                        widget.remove_class("input-error")
                        value = transformed

                    # Set value directly on group
                    group.set(field.name, value)
                except (ValueError, AttributeError) as e:
                    log.debug(f"Error syncing {field.widget_id}: {e}")

    def sync_shortcuts_from_bound_dirs(self) -> None:
        """Derive shortcut checkbox states from existing bound_dirs.

        This is the inverse of the normal sync flow. When loading a profile,
        the bound_dirs list is the source of truth. This method sets the
        checkbox states to match which system paths are already bound.
        """
        from bui.core.model.groups import QUICK_SHORTCUTS

        # Get resolved paths from bound_dirs
        bound_paths = {bd.path.resolve() for bd in self.config.bound_dirs}

        for field in QUICK_SHORTCUTS:
            shortcut_path = getattr(field, "shortcut_path", None)
            if shortcut_path is None:
                continue

            # Check if this shortcut's path is in bound_dirs
            enabled = shortcut_path.resolve() in bound_paths

            # Set the config value (checkbox will sync from this)
            if field.name in ("bind_usr", "bind_bin", "bind_lib", "bind_lib64", "bind_sbin", "bind_etc"):
                setattr(self.config.system_paths, field.name, enabled)
            elif field.name == "bind_user_config":
                setattr(self.config.desktop, field.name, enabled)

    def sync_ui_from_config(self) -> None:
        """Read config and update all UI widgets."""
        for group in self.config.all_field_groups():
            for field in group.items:
                # Skip fields without UI widgets
                if not hasattr(field, 'widget_id') or not field.widget_id:
                    continue

                try:
                    # Get value from group
                    value = group._values.get(field.name)
                    if value is None:
                        if hasattr(field, 'default_factory') and field.default_factory:
                            value = field.default_factory()
                        else:
                            value = field.default

                    # Try typed lookup (Checkbox/Input)
                    widget = self.get_widget(field.widget_id, _widget_type_for_field(field))
                    if widget is not None:
                        if hasattr(field, 'inverse_transform') and field.inverse_transform:
                            value = field.inverse_transform(value)
                        if isinstance(widget, Checkbox):
                            widget.value = bool(value)
                        else:
                            widget.value = str(value) if value is not None else ""
                        continue

                    # Generic lookup for custom widgets (FilterList, PortList, etc.)
                    widget = self.app.query_one(f"#{field.widget_id}")
                    if hasattr(widget, 'set_value'):
                        widget.set_value(value)
                except (NoMatches, ValueError, AttributeError) as e:
                    log.debug(f"Error syncing UI {field.widget_id}: {e}")

    def clear_cache(self) -> None:
        """Clear the widget cache (call when widgets are remounted)."""
        self._widget_cache.clear()

    def rebuild_bound_dirs_list(
        self,
        bound_dir_item_class: type,
        on_update: Callable[[], None],
        on_remove: Callable[[Any], None],
    ) -> None:
        """Rebuild the bound directories list from config.

        Args:
            bound_dir_item_class: The BoundDirItem widget class
            on_update: Callback for updates
            on_remove: Callback for removal
        """
        try:
            dirs_list = self.app.query_one(css(ids.BOUND_DIRS_LIST), VerticalScroll)
            for item in list(dirs_list.query(bound_dir_item_class)):
                item.remove()
            for bd in self.config.bound_dirs:
                dirs_list.mount(bound_dir_item_class(bd, on_update, on_remove))
        except NoMatches:
            log.debug("bound-dirs-list not found")

    def rebuild_overlays_list(
        self,
        overlay_item_class: type,
        on_update: Callable[[], None],
        on_remove: Callable[[Any], None],
    ) -> None:
        """Rebuild the overlays list from config.

        Args:
            overlay_item_class: The OverlayItem widget class
            on_update: Callback for updates
            on_remove: Callback for removal
        """
        try:
            overlays_list = self.app.query_one(css(ids.OVERLAYS_LIST), VerticalScroll)
            for item in list(overlays_list.query(overlay_item_class)):
                item.remove()
            for ov in self.config.overlays:
                overlays_list.mount(overlay_item_class(ov, on_update, on_remove))
            # Show/hide overlay header
            header = self.app.query_one(css(ids.OVERLAY_HEADER))
            if self.config.overlays:
                header.remove_class("hidden")
            else:
                header.add_class("hidden")
        except NoMatches:
            log.debug("overlays-list not found")

    def sync_env_button_state(self) -> None:
        """Sync the clear/restore environment button state from config."""
        try:
            btn = self.app.query_one(css(ids.TOGGLE_CLEAR_BTN), Button)
            grid = self.app.query_one(css(ids.ENV_GRID_SCROLL))
            if self.config.environment.clear_env:
                grid.add_class("hidden")
                btn.label = "Restore System Env"
                btn.variant = "primary"
            else:
                grid.remove_class("hidden")
                btn.label = "Clear Sandbox Env"
                btn.variant = "error"
        except NoMatches:
            log.debug("env button/grid not found")

    def sync_uid_gid_visibility(self) -> None:
        """Show/hide UID/GID options based on user namespace setting."""
        try:
            uid_gid = self.app.query_one(css(ids.UID_GID_OPTIONS))
            if self.config.user.unshare_user:
                uid_gid.remove_class("hidden")
            else:
                uid_gid.add_class("hidden")
        except NoMatches:
            log.debug("uid-gid-options not found")

        # Show virtual user options when user namespace enabled
        # Show username field only when uid > 0 (non-root needs a username)
        try:
            username_opts = self.app.query_one(css(ids.USERNAME_OPTIONS))
            virtual_user_opts = self.app.query_one(css(ids.VIRTUAL_USER_OPTIONS))
            uid = self.config.user.uid
            if self.config.user.unshare_user:
                # Always show overlay options when masking user identity
                virtual_user_opts.remove_class("hidden")
                # Only show username field for non-root (uid > 0)
                if uid > 0:
                    username_opts.remove_class("hidden")
                else:
                    username_opts.add_class("hidden")
            else:
                username_opts.add_class("hidden")
                virtual_user_opts.add_class("hidden")
        except NoMatches:
            log.debug("username-options or virtual-user-options not found")

    def sync_network_visibility(self) -> None:
        """Sync network options visibility based on share_net checkbox state."""
        from textual.containers import Container

        try:
            share_net_checkbox = self.get_widget(ids.OPT_NET, Checkbox)
            if share_net_checkbox is None:
                return

            share_net = share_net_checkbox.value

            # Get containers
            full_net_opts = self.app.query_one("#full-network-options", Container)
            network_mode_section = self.app.query_one("#network-mode-section", Container)
            filter_opts = self.app.query_one("#filter-options", Container)
            filter_opts_right = self.app.query_one("#filter-options-right", Container)
            audit_opts_right = self.app.query_one("#audit-options-right", Container)

            if share_net:
                # Show network options
                full_net_opts.remove_class("hidden")
                network_mode_section.remove_class("hidden")

                # Sync RadioSet selection from config
                mode = NetworkMode(self.config._network_group._values.get("network_mode", "off"))
                radio_set = self.app.query_one("#network-mode-radio", RadioSet)
                if mode == NetworkMode.OFF:
                    radio_set.index = 0
                elif mode == NetworkMode.FILTER:
                    radio_set.index = 1
                elif mode == NetworkMode.AUDIT:
                    radio_set.index = 2

                # Show/hide filter/audit based on mode
                if mode == NetworkMode.FILTER:
                    filter_opts.remove_class("hidden")
                    filter_opts_right.remove_class("hidden")
                    audit_opts_right.add_class("hidden")
                elif mode == NetworkMode.AUDIT:
                    filter_opts.add_class("hidden")
                    filter_opts_right.add_class("hidden")
                    audit_opts_right.remove_class("hidden")
                else:  # OFF
                    filter_opts.add_class("hidden")
                    filter_opts_right.add_class("hidden")
                    audit_opts_right.add_class("hidden")
            else:
                # Hide all network options
                full_net_opts.add_class("hidden")
                network_mode_section.add_class("hidden")
                filter_opts.add_class("hidden")
                filter_opts_right.add_class("hidden")
                audit_opts_right.add_class("hidden")
        except NoMatches:
            log.debug("Network containers not found for visibility sync")

    def sync_overlay_home_from_overlays(self) -> None:
        """Derive overlay_home checkbox state from existing overlays.

        This is the inverse of the normal flow. When loading a profile,
        the overlays list is the source of truth. This method sets the
        checkbox to match whether there's a home overlay.
        """
        uid = self.config.user.uid
        username = self.config.user.username

        # Determine expected home path
        if uid == 0:
            home_path = "/root"
        elif username:
            home_path = f"/home/{username}"
        else:
            home_path = None

        # Check if there's an overlay for the home directory
        has_home_overlay = False
        if home_path:
            has_home_overlay = any(ov.dest == home_path for ov in self.config.overlays)

        # Set the checkbox directly (it's UI-only, not in FIELD_MAPPINGS)
        try:
            checkbox = self.get_widget(ids.OPT_OVERLAY_HOME, Checkbox)
            if checkbox:
                checkbox.value = has_home_overlay
        except NoMatches:
            log.debug("overlay-home checkbox not found")

    def sync_dev_mode(self, dev_mode_card_class: type) -> None:
        """Sync the /dev mode card from config.

        Args:
            dev_mode_card_class: The DevModeCard widget class
        """
        try:
            dev_card = self.app.query_one(dev_mode_card_class)
            dev_card.set_mode(self.config.vfs.dev_mode)
        except NoMatches:
            log.debug("DevModeCard not found")

    def rebuild_quick_shortcuts_bound_dirs(
        self,
        bound_dir_item_class: type,
        on_update: Callable[[], None],
        on_remove: Callable[[Any], None],
    ) -> None:
        """Rebuild quick shortcut bound dirs from config checkbox states.

        Args:
            bound_dir_item_class: The BoundDirItem widget class
            on_update: Callback for updates
            on_remove: Callback for removal
        """
        from bui.core.model import BoundDirectory
        from bui.core.model.groups import QUICK_SHORTCUTS

        try:
            dirs_list = self.app.query_one(css(ids.BOUND_DIRS_LIST), VerticalScroll)

            # Now add items for each enabled quick shortcut
            for field in QUICK_SHORTCUTS:
                # Get the checkbox state from config
                if field.name in ("bind_usr", "bind_bin", "bind_lib", "bind_lib64", "bind_sbin", "bind_etc"):
                    enabled = getattr(self.config.system_paths, field.name, False)
                elif field.name == "bind_user_config":
                    enabled = getattr(self.config.desktop, field.name, False)
                else:
                    continue

                path = getattr(field, "shortcut_path", None)
                if not enabled or path is None or not path.exists():
                    continue

                # Check if already in bound_dirs (avoid duplicates)
                resolved = path.resolve()
                if any(bd.path.resolve() == resolved for bd in self.config.bound_dirs):
                    continue

                # Add to config and mount widget (same as file picker)
                bound_dir = BoundDirectory(path=path, readonly=True)
                self.config.bound_dirs.append(bound_dir)
                dirs_list.mount(
                    bound_dir_item_class(
                        bound_dir,
                        on_update,
                        on_remove,
                    )
                )
        except NoMatches:
            log.debug("Bound dirs list not found for quick shortcuts sync")
