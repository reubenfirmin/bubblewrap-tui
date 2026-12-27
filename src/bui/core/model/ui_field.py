"""Declarative UIField metadata for sandbox configuration options.

Each ``UIField`` defines a configuration option's type, default value, Textual
widget ID, label, explanation, optional bwrap flag/serializer, and optional
input validator. Actual runtime values live in typed section dataclasses in
``bui.core.model.sections``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable


class UIField:
    """Metadata descriptor for a single sandbox configuration field."""

    def __init__(
        self,
        type_: type,
        default: Any,
        widget_id: str,
        label: str,
        explanation: str,
        *,
        name: str | None = None,
        default_factory: Callable[[], Any] | None = None,
        bwrap_flag: str | None = None,
        bwrap_args: Callable[[Any], list[str]] | None = None,
        summary: str | None = None,
        value_transform: Callable[[Any], Any] | None = None,
        inverse_transform: Callable[[Any], Any] | None = None,
    ):
        self.type_ = type_
        self.default = default
        self.default_factory = default_factory
        self.widget_id = widget_id
        self.label = label
        self.explanation = explanation
        self.bwrap_flag = bwrap_flag
        self.bwrap_args = bwrap_args
        self.summary = summary or explanation
        self.value_transform = value_transform
        self.inverse_transform = inverse_transform
        self.name: str | None = name
        self.shortcut_path: Path | None = None

    def __set_name__(self, owner: type, name: str) -> None:
        self.name = name

    def __get__(self, obj: Any, owner: type | None = None) -> Any:
        if obj is None:
            return self
        if self.name not in obj.__dict__:
            if self.default_factory:
                obj.__dict__[self.name] = self.default_factory()
                return obj.__dict__[self.name]
            return self.default
        return obj.__dict__[self.name]

    def __set__(self, obj: Any, value: Any) -> None:
        obj.__dict__[self.name] = value

    def to_bwrap_args(self, value: Any) -> list[str]:
        """Generate bwrap command-line arguments for ``value``."""
        if self.bwrap_args:
            return self.bwrap_args(value)
        if self.bwrap_flag and value:
            return [self.bwrap_flag]
        return []
