"""Interactive searchable compartment picker for ``bui shell`` (with overflow & autosuggest)."""

from __future__ import annotations

from pathlib import Path

from rich.text import Text
from textual import events, on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.geometry import Size
from textual.message import Message
from textual.widgets import Input, Label, OptionList, Static
from textual.widgets.option_list import Option

from bui.core.compartments import Compartment, list_compartments
from bui.core.desktop import COLOR_HEX
from bui.core.fileutils import sanitize_terminal_text
from bui.core.runtime import inspect_all_running


def filter_compartments(compartments: list[Compartment], query: str) -> list[Compartment]:
    """Filter and rank compartments by prefix, substring, or subsequence match."""
    q = query.strip().lower()
    if not q:
        return list(compartments)

    scored: list[tuple[int, Compartment]] = []
    for comp in compartments:
        name_l = comp.name.lower()
        haystack = f"{name_l} {comp.policy.lower()} {comp.description.lower()} {comp.color.lower()}"
        if name_l == q:
            scored.append((0, comp))
        elif name_l.startswith(q):
            scored.append((1, comp))
        elif q in name_l:
            scored.append((2, comp))
        elif q in haystack:
            scored.append((3, comp))
        else:
            # Ordered character subsequence match (fuzzy autosuggest, e.g. "tc" -> "tuneconsole")
            it = iter(name_l)
            if all(ch in it for ch in q):
                scored.append((4, comp))

    scored.sort(key=lambda pair: (pair[0], pair[1].name.lower()))
    return [comp for _, comp in scored]


def _truncate_middle(text: str, max_len: int) -> str:
    """Truncate ``text`` in the middle so distinguishing suffixes stay visible (#235)."""
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    tail = max(4, (max_len - 1) // 2)
    head = max(1, max_len - 1 - tail)
    if head + 1 + tail > max_len:
        tail = max_len - 1 - head
    return f"{text[:head]}…{text[-tail:]}"


class PickerList(OptionList):
    """Report resizes once Textual has laid out the list at its new width."""

    _last_width = 0

    class WidthChanged(Message):
        pass

    def on_resize(self) -> None:
        # A new description may change only the height as the user navigates.
        width = self.content_size.width
        if width != self._last_width:
            self._last_width = width
            self.post_message(self.WidthChanged())


class CompartmentPickerApp(App[str | None]):
    """Lightweight searchable compartment picker with overflow scrolling and autosuggest."""

    ENABLE_COMMAND_PALETTE = False
    CSS = """
    Screen {
        align: center middle;
        background: $surface;
    }
    #picker-box {
        width: 78;
        max-width: 96%;
        height: 80%;
        max-height: 26;
        padding: 1 2;
        border: thick $primary;
        background: $surface;
    }
    #picker-box.compact {
        max-width: 100%;
        height: 100%;
        max-height: 100%;
        padding: 0 1;
        border: solid $primary;
    }
    #picker-title {
        text-style: bold;
        color: $text;
        margin-bottom: 1;
    }
    #picker-box.compact #picker-title {
        margin-bottom: 0;
    }
    #picker-input {
        margin-bottom: 1;
    }
    #picker-box.compact #picker-input {
        margin-bottom: 0;
    }
    #picker-list {
        height: 1fr;
        min-height: 4;
        border: solid $primary-darken-2;
    }
    #picker-desc {
        height: auto;
        min-height: 2;
        max-height: 10;
        overflow-y: auto;
        margin-top: 1;
        padding: 0 1;
        background: $boost;
        color: $text-muted;
    }
    #picker-box.compact #picker-desc {
        margin-top: 0;
        max-height: 8;
    }
    #picker-hint {
        height: 1;
        margin-top: 1;
        color: $text-muted;
    }
    #picker-box.compact #picker-hint {
        margin-top: 0;
    }
    """

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", show=False),
        Binding("ctrl+c", "cancel", "Cancel", show=False),
    ]

    def __init__(
        self,
        *,
        compartments: list[Compartment],
        running_names: set[str] | None = None,
        title: str = "Select a compartment",
    ) -> None:
        super().__init__()
        self._all = list(compartments)
        self._running_names = set(running_names or ())
        self._filtered: list[Compartment] = list(compartments)
        self._title_text = sanitize_terminal_text(title)
        self._name_width = min(28, max((len(c.name) for c in self._all), default=12))
        self._policy_width = min(18, max((len(f"[{c.policy}]") for c in self._all), default=8))
        self._compact_status = False
        self._show_policy_col = True

    def compose(self) -> ComposeResult:
        with Vertical(id="picker-box"):
            yield Label(self._title_text, id="picker-title")
            yield Input(placeholder="Filter compartments (fuzzy match)...", id="picker-input")
            yield PickerList(id="picker-list")
            yield Static("", id="picker-desc")
            yield Static("", id="picker-hint")

    def _update_column_widths(self) -> None:
        """Adapt name/policy/status columns to available picker width so suffixes never right-clip (#235)."""
        max_name = max((len(c.name) for c in self._all), default=12)
        max_policy = max((len(f"[{c.policy}]") for c in self._all), default=8)
        avail = 0
        try:
            opt_list = self.query_one("#picker-list", OptionList)
            avail = opt_list.content_size.width
        except Exception:
            avail = 0
        if avail <= 0:
            term_w = self.size.width if self.size.width > 0 else 78
            # Box width is min(78, 96% of term), minus box border/padding (6) and list border/padding/scrollbar (5)
            avail = max(16, min(78, int(term_w * 0.96)) - 11)

        # Full layout: "● " (2) + name + "  " (2) + policy + "  ● running" (11) = name + policy + 15
        # Compact status layout: "● " (2) + name + "  " (2) + policy + " ●" (2) = name + policy + 6
        # Ultra-narrow layout (no policy col): "● " (2) + name + " ●" (2) = name + 4
        if avail >= 44:
            self._compact_status = False
            self._show_policy_col = True
            self._policy_width = min(18, max_policy, max(8, (avail - 15) // 3))
            self._name_width = max(8, min(28, max_name, avail - 15 - self._policy_width))
        elif avail >= 30:
            self._compact_status = True
            self._show_policy_col = True
            self._policy_width = min(12, max_policy, max(6, (avail - 6) // 3))
            self._name_width = max(8, min(28, max_name, avail - 6 - self._policy_width))
        else:
            self._compact_status = True
            self._show_policy_col = False
            self._policy_width = 0
            self._name_width = max(6, min(28, max_name, avail - 4))

    def _sync_compact_layout(self, size: Size) -> None:
        try:
            box = self.query_one("#picker-box", Vertical)
        except Exception:
            return
        compact = size.width <= 55 or size.height <= 24
        box.set_class(compact, "compact")

    def on_mount(self) -> None:
        self._sync_compact_layout(self.size)
        self._update_column_widths()
        self._rebuild_options("")
        self.query_one("#picker-input", Input).focus()

    def on_resize(self, event: events.Resize) -> None:
        self._sync_compact_layout(event.size)

    @on(PickerList.WidthChanged)
    def _resize_options(self) -> None:
        try:
            inp = self.query_one("#picker-input", Input)
            opt_list = self.query_one("#picker-list", OptionList)
        except Exception:
            return
        prev_idx = opt_list.highlighted
        self._update_column_widths()
        self._rebuild_options(inp.value, preserve_index=prev_idx)

    def _format_option(self, comp: Compartment) -> Text:
        hex_col = COLOR_HEX.get(comp.color, "#3B82F6")
        safe_name = sanitize_terminal_text(comp.name)
        safe_policy = sanitize_terminal_text(comp.policy)
        name = _truncate_middle(safe_name, self._name_width)
        t = Text(no_wrap=True, overflow="ellipsis")
        t.append("● ", style=f"bold {hex_col}")
        t.append(f"{name:<{self._name_width}}", style="bold")
        if self._show_policy_col and self._policy_width > 0:
            policy_label = f"[{safe_policy}]"
            if len(policy_label) > self._policy_width:
                policy_label = f"[{_truncate_middle(safe_policy, max(3, self._policy_width - 2))}]"
            t.append("  ")
            t.append(f"{policy_label:<{self._policy_width}}", style="cyan")
        if self._compact_status:
            if comp.name in self._running_names:
                t.append(" ●", style="bold #22C55E")
            else:
                t.append(" ○", style="dim")
        else:
            if comp.name in self._running_names:
                t.append("  ● running", style="bold #22C55E")
            else:
                t.append("  ○ stopped", style="dim")
        return t

    def _update_description(self, index: int | None = None) -> None:
        desc_widget = self.query_one("#picker-desc", Static)
        if not self._filtered:
            desc_widget.update(Text("No matching compartments", style="dim"))
            return
        if index is None:
            index = self.query_one("#picker-list", OptionList).highlighted
        if index is None or not 0 <= index < len(self._filtered):
            index = 0
        comp = self._filtered[index]
        # Always show full untruncated identity & policy even without a description (#235, #381).
        txt = Text()
        txt.append(sanitize_terminal_text(comp.name), style="bold")
        txt.append(f" [{sanitize_terminal_text(comp.policy)}]", style="cyan")
        if comp.name in self._running_names:
            txt.append(" • running", style="bold #22C55E")
        else:
            txt.append(" • stopped", style="dim")
        if comp.description:
            txt.append("\n")
            txt.append(sanitize_terminal_text(comp.description, preserve_newlines=True))
        else:
            txt.append(" • No description", style="dim")
        desc_widget.update(txt)

    def _rebuild_options(self, query: str, *, preserve_index: int | None = None) -> None:
        self._filtered = filter_compartments(self._all, query)
        opt_list = self.query_one("#picker-list", OptionList)
        opt_list.clear_options()
        for comp in self._filtered:
            opt_list.add_option(Option(self._format_option(comp), id=comp.name))
        if self._filtered:
            idx = 0
            if preserve_index is not None and 0 <= preserve_index < len(self._filtered):
                idx = preserve_index
            opt_list.highlighted = idx
            self._update_description(idx)
        else:
            self._update_description(None)
        hint = self.query_one("#picker-hint", Static)
        hint.update(
            Text(
                f"{len(self._filtered)}/{len(self._all)} compartments • ↑/↓ move • Enter select • Esc cancel",
                no_wrap=True,
                overflow="ellipsis",
            )
        )

    @on(Input.Changed, "#picker-input")
    def _on_filter_changed(self, event: Input.Changed) -> None:
        self._rebuild_options(event.value)

    @on(Input.Submitted, "#picker-input")
    def _on_input_submitted(self) -> None:
        self._select_highlighted()

    @on(OptionList.OptionHighlighted, "#picker-list")
    def _on_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        self._update_description(event.option_index)

    @on(OptionList.OptionSelected, "#picker-list")
    def _on_option_selected(self, event: OptionList.OptionSelected) -> None:
        self.exit(event.option.id)

    def on_key(self, event: events.Key) -> None:
        opt_list = self.query_one("#picker-list", OptionList)
        if not self._filtered:
            return
        if event.key == "down":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted or 0
            opt_list.highlighted = min(cur + 1, len(self._filtered) - 1)
            self._update_description(opt_list.highlighted)
        elif event.key == "up":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted or 0
            opt_list.highlighted = max(cur - 1, 0)
            self._update_description(opt_list.highlighted)
        elif event.key == "pagedown":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted or 0
            opt_list.highlighted = min(cur + 5, len(self._filtered) - 1)
            self._update_description(opt_list.highlighted)
        elif event.key == "pageup":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted or 0
            opt_list.highlighted = max(cur - 5, 0)
            self._update_description(opt_list.highlighted)

    def _select_highlighted(self) -> None:
        if not self._filtered:
            return
        opt_list = self.query_one("#picker-list", OptionList)
        idx = opt_list.highlighted
        if idx is None or idx < 0 or idx >= len(self._filtered):
            idx = 0
        self.exit(self._filtered[idx].name)

    def action_cancel(self) -> None:
        self.exit(None)


def pick_compartment(
    *,
    base_dir: Path | None = None,
    running_dir: Path | None = None,
    proc_root: Path = Path("/proc"),
    title: str = "Select a compartment for shell",
) -> str | None:
    """Run the interactive compartment picker and return the selected name (or None)."""
    compartments = list_compartments(base_dir=base_dir)
    if not compartments:
        return None
    snaps = inspect_all_running(prune_stale=True, running_dir=running_dir, proc_root=proc_root)
    running_names = {s.instance.compartment for s in snaps if s.instance.compartment}
    app = CompartmentPickerApp(
        compartments=compartments,
        running_names=running_names,
        title=title,
    )
    return app.run()
