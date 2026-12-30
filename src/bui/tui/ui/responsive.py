"""Shared responsive terminal breakpoints and compact-screen mixin for TUI & Manager (#276)."""

from __future__ import annotations

from textual.screen import Screen

# Single source of truth for narrow/compact layout breakpoints across TUI & Manager.
COMPACT_UI_WIDTH = 105
NARROW_DASHBOARD_WIDTH = 90
COMPACT_SHORTCUTS_HEIGHT = 40


class CompactScreenMixin:
    """Mixin for Textual ``App`` subclasses that synchronize ``.compact`` on screens."""

    compact_width: int = COMPACT_UI_WIDTH

    def _is_compact_width(self, width: int | None = None) -> bool:
        w = width if width is not None else self.size.width  # type: ignore[attr-defined]
        return w < self.compact_width

    def _sync_compact_class(self, width: int | None = None) -> None:
        is_compact = self._is_compact_width(width)
        for scr in self.screen_stack:  # type: ignore[attr-defined]
            scr.set_class(is_compact, "compact")

    def _apply_compact_to_screen(self, screen: object) -> None:
        if isinstance(screen, Screen):
            screen.set_class(self._is_compact_width(), "compact")
