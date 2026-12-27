"""Typed UI <-> SectionBase field synchronization helpers."""

from __future__ import annotations

import logging
from typing import Any

from textual.css.query import NoMatches, WrongType
from textual.widget import Widget
from textual.widgets import Checkbox, Input

from bui.core.model.sections import SectionBase

log = logging.getLogger(__name__)


def _widget_type_for_field(field: Any) -> type[Checkbox | Input]:
    """Infer Textual widget type from a UIField's Python type."""
    return Checkbox if field.type_ == bool else Input


def sync_field_from_ui(container: Widget, section: SectionBase, field: Any) -> None:
    """Read a single ``UIField`` widget inside ``container`` into ``section``."""
    widget_id = getattr(field, "widget_id", None)
    if not widget_id or not field.name:
        return

    try:
        widget = container.query_one(f"#{widget_id}", _widget_type_for_field(field))
    except (NoMatches, WrongType):
        return

    try:
        value = widget.value
        if getattr(field, "value_transform", None):
            transformed = field.value_transform(value)
            if transformed is None:
                widget.add_class("input-error")
                return
            widget.remove_class("input-error")
            value = transformed
        setattr(section, field.name, value)
    except (ValueError, AttributeError) as exc:
        log.debug("Error syncing %s from UI: %s", widget_id, exc)


def sync_field_to_ui(container: Widget, section: SectionBase, field: Any) -> None:
    """Write a single ``UIField`` value from ``section`` into ``container``."""
    widget_id = getattr(field, "widget_id", None)
    if not widget_id or not field.name:
        return

    value = getattr(section, field.name, None)
    if value is None:
        if getattr(field, "default_factory", None):
            value = field.default_factory()
        else:
            value = field.default

    # Try standard Checkbox / Input lookup first
    try:
        widget = container.query_one(f"#{widget_id}", _widget_type_for_field(field))
        if getattr(field, "inverse_transform", None):
            value = field.inverse_transform(value)
        if isinstance(widget, Checkbox):
            with widget.prevent(Checkbox.Changed):
                widget.value = bool(value)
        else:
            with widget.prevent(Input.Changed):
                widget.value = str(value) if value is not None else ""
        return
    except (NoMatches, WrongType):
        pass
    except (ValueError, AttributeError) as exc:
        log.debug("Error syncing %s to UI: %s", widget_id, exc)
        return

    # Fall back to custom widgets exposing set_value() (FilterList, PortList, FilterModeRadio)
    try:
        custom = container.query_one(f"#{widget_id}")
        if hasattr(custom, "set_value"):
            custom.set_value(value)
    except (NoMatches, ValueError, AttributeError) as exc:
        log.debug("Error syncing custom widget %s to UI: %s", widget_id, exc)


def sync_section_from_ui(container: Widget, section: SectionBase) -> None:
    """Read all widgets owned by ``section`` inside ``container`` into ``section``."""
    for field in section.items:
        sync_field_from_ui(container, section, field)


def sync_section_to_ui(container: Widget, section: SectionBase) -> None:
    """Write all values from ``section`` into their widgets inside ``container``."""
    for field in section.items:
        sync_field_to_ui(container, section, field)
