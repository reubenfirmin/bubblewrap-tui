"""Textual messages for cross-tab communication inside ProfileEditorTabs."""

from __future__ import annotations

from textual.message import Message


class ConfigChanged(Message):
    """Posted by an editor tab whenever ``SandboxConfig`` changes."""


class EditorStatus(Message):
    """Posted by an editor tab to display a status bar message."""

    def __init__(self, text: str, *, is_error: bool = False) -> None:
        super().__init__()
        self.text = text
        self.is_error = is_error


class HomeOverlayToggled(Message):
    """Posted by SandboxTab when the ephemeral home overlay toggle changes."""

    def __init__(self, enabled: bool) -> None:
        super().__init__()
        self.enabled = enabled


class HomeOverlayRemoved(Message):
    """Posted by OverlaysTab when a managed home overlay row is removed."""

    def __init__(self, dest: str) -> None:
        super().__init__()
        self.dest = dest
