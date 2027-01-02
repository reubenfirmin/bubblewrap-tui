"""Network filtering widgets: PastaStatus, FilterModeRadio, FilterList, PortList."""

import logging
from typing import Any, Callable

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, VerticalScroll
from textual.css.query import NoMatches
from textual.widgets import Button, Input, Label, Static

from bui.core.fileutils import sanitize_terminal_text

log = logging.getLogger(__name__)


class PastaStatus(Container):
    """Shows pasta installation status and install command if missing."""

    def __init__(self) -> None:
        super().__init__()
        self._installed = False
        self._message = ""

    def compose(self) -> ComposeResult:
        from bui.core.net import get_pasta_status

        self._installed, self._message = get_pasta_status()
        if self._installed:
            status = Text("pasta: ")
            status.append("installed", style="green")
            yield Static(status, id="pasta-status")
        else:
            status = Text("pasta: ")
            status.append("not found", style="red")
            status.append(f" - {sanitize_terminal_text(self._message, preserve_newlines=True)}")
            yield Static(status, id="pasta-status")

    @property
    def is_installed(self) -> bool:
        return self._installed


class FilterModeRadio(Container):
    """Radio button group for Off/Whitelist/Blacklist filter mode."""

    def __init__(
        self,
        mode: str = "off",
        on_change: Callable | None = None,
        radio_id: str = "",
    ) -> None:
        super().__init__(id=radio_id)
        self._mode = mode
        self._on_change = on_change
        self._radio_id = radio_id
        self._radioset_id = f"{radio_id}-set" if radio_id else ""

    def compose(self) -> ComposeResult:
        from textual.widgets import RadioButton, RadioSet

        with RadioSet(id=self._radioset_id):
            yield RadioButton("Off", value=(self._mode == "off"))
            yield RadioButton("Whitelist", value=(self._mode == "whitelist"))
            yield RadioButton("Blacklist", value=(self._mode == "blacklist"))

    def on_radio_set_changed(self, event) -> None:
        """Handle radio selection change."""
        modes = ["off", "whitelist", "blacklist"]
        if event.pressed:
            new_mode = modes[event.radio_set.pressed_index]
            if new_mode == self._mode:
                return
            self._mode = new_mode
            if self._on_change:
                self._on_change(self._mode)

    @property
    def mode(self) -> str:
        return self._mode

    def set_mode(self, mode: str) -> None:
        """Set the mode programmatically."""
        from textual.widgets import RadioButton, RadioSet

        self._mode = mode
        modes = ["off", "whitelist", "blacklist"]
        if mode in modes:
            idx = modes.index(mode)
            try:
                radio_set = self.query_one(RadioSet)
                buttons = list(radio_set.query(RadioButton))
                if idx < len(buttons) and not buttons[idx].value:
                    buttons[idx].value = True
            except NoMatches:
                log.debug("FilterModeRadio RadioSet not mounted yet")

    def set_value(self, value: str) -> None:
        """Common interface for config sync."""
        self.set_mode(value)


class EditableListItem(Container):
    """A single item row with label and remove button inside :class:`EditableList` (#276)."""

    def __init__(self, value: Any, on_remove: Callable, *, label: str | None = None) -> None:
        super().__init__()
        self.value = value
        self._label = label if label is not None else str(value)
        self._on_remove = on_remove

    def compose(self) -> ComposeResult:
        yield Label(
            sanitize_terminal_text(self._label),
            classes="filter-item-label",
            markup=False,
        )
        yield Button("x", classes="filter-remove-btn", variant="error")

    @on(Button.Pressed, ".filter-remove-btn")
    def on_remove_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self._on_remove(self)


class EditableList(Container):
    """Generic add/remove list widget with validation and duplicate suppression (#276)."""

    item_cls: type[EditableListItem] = EditableListItem

    def __init__(
        self,
        items: list[Any],
        on_add: Callable,
        on_remove: Callable,
        *,
        placeholder: str = "Enter value...",
        list_id: str = "",
        input_id: str = "",
        add_btn_id: str = "",
        validate_fn: Callable[[str], bool] | None = None,
        parse_fn: Callable[[str], Any] | None = None,
    ) -> None:
        super().__init__(id=list_id)
        self._items = items
        self._on_add = on_add
        self._on_remove = on_remove
        self._placeholder = placeholder
        self._list_id = list_id
        self._scroll_id = f"{list_id}-scroll" if list_id else ""
        self._input_id = input_id
        self._add_btn_id = add_btn_id
        self._validate_fn = validate_fn
        self._parse_fn = parse_fn

    def _make_item(self, value: Any) -> EditableListItem:
        return self.item_cls(value, self._handle_remove)

    def compose(self) -> ComposeResult:
        with VerticalScroll(id=self._scroll_id, classes="filter-list-scroll"):
            for item in self._items:
                yield self._make_item(item)
        with Horizontal(classes="filter-add-row"):
            yield Input(placeholder=self._placeholder, id=self._input_id)
            yield Button("+", id=self._add_btn_id, variant="success")

    def _handle_remove(self, item: EditableListItem) -> None:
        """Handle item removal."""
        if item.value in self._items:
            self._items.remove(item.value)
        item.remove()
        self._on_remove(item.value)

    @on(Button.Pressed)
    def on_add_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == self._add_btn_id:
            event.stop()
            self._add_item()

    @on(Input.Submitted)
    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == self._input_id:
            event.stop()
            self._add_item()

    def _add_item(self) -> None:
        """Validate, parse, and append an item from the input field."""
        try:
            input_widget = self.query_one(f"#{self._input_id}", Input)
            raw = input_widget.value.strip()
            if not raw:
                return
            if self._validate_fn and not self._validate_fn(raw):
                return
            parsed = self._parse_fn(raw) if self._parse_fn is not None else raw
            if parsed in self._items:
                input_widget.value = ""
                return
            self._items.append(parsed)
            input_widget.value = ""
            list_scroll = self.query_one(f"#{self._scroll_id}", VerticalScroll)
            list_scroll.mount(self._make_item(parsed))
            self._on_add(parsed)
        except NoMatches:
            log.debug("%s widgets not mounted when adding item", type(self).__name__)

    def refresh_items(self, items: list[Any]) -> None:
        """Refresh the list with new items."""
        self._items = items
        try:
            list_scroll = self.query_one(f"#{self._scroll_id}", VerticalScroll)
            for item in list(list_scroll.query(self.item_cls)):
                item.remove()
            for value in items:
                list_scroll.mount(self._make_item(value))
        except NoMatches:
            log.debug("%s scroll container not mounted during refresh", type(self).__name__)

    def set_value(self, value: list[Any]) -> None:
        """Common interface for config sync."""
        self.refresh_items(value)


class FilterListItem(EditableListItem):
    """A single item in a filter list (hostname or CIDR)."""


class FilterList(EditableList):
    """A list of filter items with add/remove functionality."""

    item_cls = FilterListItem

    def __init__(
        self,
        items: list[str],
        on_add: Callable,
        on_remove: Callable,
        placeholder: str = "Enter value...",
        list_id: str = "",
        input_id: str = "",
        add_btn_id: str = "",
        validate_fn: Callable[[str], bool] | None = None,
    ) -> None:
        super().__init__(
            items,
            on_add,
            on_remove,
            placeholder=placeholder,
            list_id=list_id,
            input_id=input_id,
            add_btn_id=add_btn_id,
            validate_fn=validate_fn,
        )


class PortListItem(EditableListItem):
    """A single port item in the port list."""

    def __init__(self, port: int, on_remove: Callable) -> None:
        super().__init__(port, on_remove, label=str(port))
        self.port = port


class PortList(EditableList):
    """A list of port numbers with add/remove functionality."""

    item_cls = PortListItem

    def __init__(
        self,
        ports: list[int],
        on_add: Callable,
        on_remove: Callable,
        list_id: str = "",
        input_id: str = "",
        add_btn_id: str = "",
    ) -> None:
        from bui.core.net import validate_port

        super().__init__(
            ports,
            on_add,
            on_remove,
            placeholder="Port (1-65535)",
            list_id=list_id,
            input_id=input_id,
            add_btn_id=add_btn_id,
            validate_fn=validate_port,
            parse_fn=int,
        )

    @property
    def _ports(self) -> list[int]:
        return self._items

    @_ports.setter
    def _ports(self, value: list[int]) -> None:
        self._items = value

    def refresh_ports(self, ports: list[int]) -> None:
        """Refresh the list with new ports."""
        self.refresh_items(ports)
