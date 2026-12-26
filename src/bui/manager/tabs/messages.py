"""Textual messages emitted by Inspector tab widgets to CompartmentInspectorScreen."""

from __future__ import annotations

from textual.message import Message


class InspectorStatus(Message):
    """Request the inspector screen to update its status bar."""

    def __init__(self, text: str) -> None:
        super().__init__()
        self.text = text


class RestartRequired(Message):
    """Notify the inspector that an immutable setting changed on a running compartment."""


class RefreshRequested(Message):
    """Request a full inspector reload."""

    def __init__(self, *, recalc_usage: bool = True) -> None:
        super().__init__()
        self.recalc_usage = recalc_usage


class LivePollRequested(Message):
    """Request an immediate live processes + network poll."""


class CompartmentUpdated(Message):
    """Notify the inspector that compartment metadata was modified in-place."""

    def __init__(self, *, recalc_usage: bool = False) -> None:
        super().__init__()
        self.recalc_usage = recalc_usage
