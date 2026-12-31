"""Self-contained Summary tab widget for ProfileEditorTabs."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from rich.markup import escape as escape_markup
from textual.app import ComposeResult
from textual.containers import Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.widgets import Label, Static

from bui.core.fileutils import sanitize_terminal_text
from bui.tui.ui.ids import css
import bui.tui.ui.ids as ids

if TYPE_CHECKING:
    from bui.core.model import SandboxConfig

log = logging.getLogger(__name__)


class SummaryTab(Vertical):
    """Read-only preview tab rendering the live bwrap command, summary, and security warnings."""

    def __init__(self, config: SandboxConfig, *, version: str = "0.0", **kwargs) -> None:
        super().__init__(**kwargs)
        self._config = config
        self._version = version

    def set_config(self, config: SandboxConfig) -> None:
        self._config = config

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="summary-tab-content"):
            yield Static(
                f"Bubblewrap TUI\nVersion {sanitize_terminal_text(self._version)}",
                id="summary-header",
                markup=False,
            )
            yield Static("", id="security-warning", classes="security-warning", markup=False)
            yield Label("Command Preview", classes="section-label")
            yield Static(self._format_command_colored(), id="command-preview", markup=True)
            yield Label("Summary", classes="section-label")
            yield Static(self._format_explanation_colored(), id="explanation", markup=True)

    def _format_command_colored(self) -> str:
        from bui.core.bwrap import BubblewrapSerializer

        try:
            return BubblewrapSerializer(self._config).serialize_colored()
        except ValueError as exc:
            safe_exc = escape_markup(sanitize_terminal_text(str(exc), preserve_newlines=True))
            return f"[dim](Command preview unavailable: {safe_exc})[/dim]"

    def _format_explanation_colored(self) -> str:
        from bui.core.bwrap_display import BubblewrapSummarizer

        try:
            return BubblewrapSummarizer(self._config).summarize_colored()
        except ValueError as exc:
            safe_exc = escape_markup(sanitize_terminal_text(str(exc), preserve_newlines=True))
            return f"[dim](Summary preview unavailable: {safe_exc})[/dim]"

    def _get_security_warnings(self) -> list[str]:
        warnings: list[str] = []
        if self._config.vfs.dev_mode == "full":
            warnings.append(
                "WARNING: Full /dev mode enabled. Sandbox has access to dangerous "
                "devices like /dev/mem and /dev/sda which can enable sandbox escape."
            )
        if self._config.desktop.allow_display and self._config.desktop.allow_x11:
            warnings.append(
                "WARNING: X11 / XWayland enabled (allow_x11). X11 provides no isolation — "
                "sandboxed apps can keylog and inject input across host windows."
            )
        if self._config.desktop.allow_dbus and self._config.desktop.dbus_raw:
            warnings.append(
                "WARNING: Raw host D-Bus enabled (dbus_raw). Unfiltered session bus access "
                "can escape the sandbox via host services (e.g. systemd1)."
            )
        if self._config.desktop.allow_pipewire_raw:
            warnings.append(
                "WARNING: Raw PipeWire socket enabled (allow_pipewire_raw). Exposes "
                "unrestricted host PipeWire graph, microphone, and webcam control."
            )
        if self._config.network.share_net and not self._config.network_filter.requires_pasta():
            warnings.append(
                "WARNING: Direct host network enabled (--share-net). Shares host network "
                "namespace and abstract Unix sockets (bypasses pasta filtering)."
            )
        if not self._config.namespace.enable_seccomp and not self._config.namespace.seccomp_strict:
            warnings.append(
                "WARNING: Seccomp syscall filtering is disabled. Dangerous kernel syscalls "
                "and exploit primitives are not filtered."
            )
        return warnings

    def refresh_security_warning(self) -> None:
        try:
            warning_widget = self.query_one(css(ids.SECURITY_WARNING), Static)
            warnings = self._get_security_warnings()
            if warnings:
                warning_widget.update(
                    "\n".join(sanitize_terminal_text(w, preserve_newlines=True) for w in warnings)
                )
                warning_widget.add_class("-visible")
            else:
                warning_widget.update("")
                warning_widget.remove_class("-visible")
        except NoMatches:
            pass

    def refresh_preview(self) -> None:
        """Re-render the command preview, summary explanation, and security warning."""
        try:
            self.query_one(css(ids.COMMAND_PREVIEW), Static).update(
                self._format_command_colored()
            )
            self.query_one(css(ids.EXPLANATION), Static).update(
                self._format_explanation_colored()
            )
            self.refresh_security_warning()
        except NoMatches:
            log.debug("Preview widgets not mounted yet")
