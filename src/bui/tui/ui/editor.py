"""Reusable multi-tab ProfileEditorTabs widget shared by bui profile and Compartment Inspector."""

from __future__ import annotations

from typing import TYPE_CHECKING

from textual import on
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import TabbedContent, TabPane

from bui.tui.ui.messages import ConfigChanged, HomeOverlayRemoved, HomeOverlayToggled
from bui.tui.ui.tabs import (
    DirectoriesTab,
    EnvironmentTab,
    NetworkConfigTab,
    OverlaysTab,
    SandboxTab,
    SummaryTab,
    env_column_count_for_width,
)

if TYPE_CHECKING:
    from bui.core.model import SandboxConfig

from bui.tui.ui.responsive import (
    COMPACT_SHORTCUTS_HEIGHT,
    COMPACT_UI_WIDTH as NARROW_EDITOR_WIDTH,
)


class ProfileEditorTabs(Vertical):
    """Self-contained 6-tab sandbox/profile editor widget.

    Embedded both in ``BubblewrapTUI`` (``bui profile`` / ad-hoc TUI) and in
    ``PolicyEditorModal`` (Compartment Inspector → Policy → Edit Base Profile).
    """

    def __init__(
        self,
        config: SandboxConfig,
        *,
        version: str = "0.0",
        initial_tab: str = "dirs-tab",
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self._config = config
        self._version = version
        self._initial_tab = initial_tab
        self.last_validation_warnings: list[str] = []

    @property
    def config(self) -> SandboxConfig:
        return self._config

    @property
    def directories_tab(self) -> DirectoriesTab:
        return self.query_one("#editor-dirs-tab", DirectoriesTab)

    @property
    def environment_tab(self) -> EnvironmentTab:
        return self.query_one("#editor-env-tab", EnvironmentTab)

    @property
    def sandbox_tab(self) -> SandboxTab:
        return self.query_one("#editor-sandbox-tab", SandboxTab)

    @property
    def network_tab(self) -> NetworkConfigTab:
        return self.query_one("#editor-network-tab", NetworkConfigTab)

    @property
    def overlays_tab(self) -> OverlaysTab:
        return self.query_one("#editor-overlays-tab", OverlaysTab)

    @property
    def summary_tab(self) -> SummaryTab:
        return self.query_one("#editor-summary-tab", SummaryTab)

    def compose(self) -> ComposeResult:
        with TabbedContent(initial=self._initial_tab, id="config-tabs"):
            with TabPane("Directories", id="dirs-tab"):
                yield DirectoriesTab(self._config, id="editor-dirs-tab")
            with TabPane("Environment", id="env-tab"):
                yield EnvironmentTab(self._config, id="editor-env-tab")
            with TabPane("Sandbox", id="sandbox-tab"):
                yield SandboxTab(self._config, id="editor-sandbox-tab")
            with TabPane("Network", id="network-tab"):
                yield NetworkConfigTab(self._config, id="editor-network-tab")
            with TabPane("Overlays", id="overlays-tab"):
                yield OverlaysTab(self._config, id="editor-overlays-tab")
            with TabPane("Summary", id="summary-tab"):
                yield SummaryTab(self._config, version=self._version, id="editor-summary-tab")

    def set_config(self, config: SandboxConfig) -> None:
        """Replace the active ``SandboxConfig`` across all 6 tab widgets."""
        self._config = config
        if not self.is_mounted:
            return
        self.directories_tab.set_config(config)
        self.environment_tab.set_config(config)
        self.sandbox_tab.set_config(config)
        self.network_tab.set_config(config)
        self.overlays_tab.set_config(config)
        self.summary_tab.set_config(config)

    def sync_shortcuts_from_bound_dirs(self) -> None:
        """Derive quick shortcut flags from ``config.bound_dirs`` (profile load)."""
        self.directories_tab.sync_shortcuts_from_bound_dirs()

    def sync_from_config(self) -> None:
        """Synchronize every tab widget from the current ``SandboxConfig``."""
        self.directories_tab.sync_from_config()
        self.environment_tab.sync_from_config()
        self.sandbox_tab.sync_from_config()
        self.network_tab.sync_from_config()
        self.overlays_tab.sync_from_config()
        self.summary_tab.refresh_preview()

    def sync_to_config(self) -> None:
        """Read form inputs/checkboxes from all tabs into ``SandboxConfig``."""
        self.directories_tab.sync_to_config()
        self.sandbox_tab.sync_to_config()
        self.network_tab.sync_to_config()

    def update_preview(self) -> None:
        """Refresh the Summary tab command preview, explanation, and warnings."""
        self.summary_tab.refresh_preview()

    def update_security_warning(self) -> None:
        """Refresh the security warning banner."""
        self.summary_tab.refresh_security_warning()

    def apply_responsive_layout(self, width: int, height: int) -> None:
        """Adapt multi-column layouts and environment grid to terminal dimensions (#17)."""
        if width < NARROW_EDITOR_WIDTH:
            self.add_class("narrow")
        else:
            self.remove_class("narrow")

        self.environment_tab.set_column_count(env_column_count_for_width(width))
        self.directories_tab.set_compact_height(height < COMPACT_SHORTCUTS_HEIGHT)

    def validate_config(self, *, for_save: bool = False) -> str | None:
        """Validate ``SandboxConfig`` before executing or saving a profile (#346)."""
        from bui.core.detection import detect_dbus_session
        from bui.core.profiles import ProfileValidationError, validate_config as validate_policy_config

        self.last_validation_warnings = []
        user = self._config.user
        if user.synthetic_passwd and user.username:
            if user.uid is None:
                return "Synthetic user enabled but UID not set. Configure UID in User Identity."
            if user.gid is None:
                return "Synthetic user enabled but GID not set. Configure GID in User Identity."

        try:
            warnings = validate_policy_config(self._config)
        except ProfileValidationError as e:
            return str(e)

        self.last_validation_warnings = list(warnings)
        net = self._config.network
        if (
            net.share_net
            and net.network_mode == "off"
            and (
                net.hostname_mode != "off"
                or net.ip_mode != "off"
                or net.hostname_hosts
                or net.ip_cidrs
                or net.expose_ports
                or net.host_ports
            )
        ):
            self.last_validation_warnings.append(
                "Direct host networking (--share-net) is selected while IP/DNS rules "
                "or port forwards are configured; those rules are INACTIVE in Direct mode."
            )
        if for_save and self.last_validation_warnings:
            try:
                self.notify(
                    "Policy warning: " + "; ".join(self.last_validation_warnings),
                    severity="warning",
                    timeout=8,
                )
            except Exception:
                pass

        if not for_save and self._config.desktop.allow_dbus:
            if not detect_dbus_session():
                return (
                    "D-Bus access enabled but no D-Bus session socket found. "
                    "Check $XDG_RUNTIME_DIR/bus or $DBUS_SESSION_BUS_ADDRESS."
                )

        return None

    @on(ConfigChanged)
    def _on_config_changed(self) -> None:
        self.update_preview()

    @on(HomeOverlayToggled)
    def _on_home_overlay_toggled(self, event: HomeOverlayToggled) -> None:
        self.overlays_tab.apply_home_overlay_toggle(event.enabled)
        self.environment_tab.rebuild_grid()

    @on(HomeOverlayRemoved)
    def _on_home_overlay_removed(self, _event: HomeOverlayRemoved) -> None:
        self.sandbox_tab.set_overlay_home_checked(False)
        self.environment_tab.rebuild_grid()
