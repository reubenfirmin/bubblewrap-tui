"""Shared domain exception hierarchy for bubblewrap-tui.

Lives under ``bui.core.model`` so low-level model validation can raise
``ProfileValidationError`` without importing ``bui.core.profiles`` (breaking
the ``model <-> profiles`` cycle), and all host-side domain errors share a
single ``BuiError`` base class.

Note: Standalone ``python3 -I`` sandbox daemon scripts remain stdlib-only at
top level and do not import from ``bui.core.model.errors``.
"""

from __future__ import annotations

from pathlib import Path


class BuiError(Exception):
    """Base exception for domain errors across bubblewrap-tui."""


class ProfileError(BuiError):
    """Raised when policy loading, migration, or saving fails."""


class ProfileValidationError(ProfileError):
    """Raised when policy validation fails."""


class ProfileNotFoundError(ProfileError):
    """Raised when a requested policy cannot be found on disk or in built-ins."""

    def __init__(self, message: str, *, path: Path | None = None) -> None:
        super().__init__(message)
        self.path = path
