"""Interactive searchable compartment picker for ``bui shell`` (with overflow & autosuggest)."""

from __future__ import annotations

from pathlib import Path

from rich.text import Text
from textual import events, on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.widgets import Input, Label, OptionList, Static
from textual.widgets.option_list import Option

from bui.core.compartments import Compartment, list_compartments
from bui.core.desktop import COLOR_HEX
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
    #picker-title {
        text-style: bold;
        color: $text;
        margin-bottom: 1;
    }
    #picker-input {
        margin-bottom: 1;
    }
    #picker-list {
        height: 1fr;
        border: solid $primary-darken-2;
    }
    #picker-hint {
        height: 1;
        margin-top: 1;
        color: $text-muted;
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
        self._title_text = title

    def compose(self) -> ComposeResult:
        with Vertical(id="picker-box"):
            yield Label(self._title_text, id="picker-title")
            yield Input(placeholder="Type to filter (fuzzy match, ↑/↓ move, Enter select, Esc cancel)...", id="picker-input")
            yield OptionList(id="picker-list")
            yield Static("", id="picker-hint")

    def on_mount(self) -> None:
        self._rebuild_options("")
        self.query_one("#picker-input", Input).focus()

    def _format_option(self, comp: Compartment) -> Text:
        hex_col = COLOR_HEX.get(comp.color, "#3B82F6")
        t = Text()
        t.append("● ", style=f"bold {hex_col}")
        t.append(f"{comp.name:<20}", style="bold")
        t.append(f" [{comp.policy}]", style="cyan")
        if comp.name in self._running_names:
            t.append("  ● running", style="bold #22C55E")
        else:
            t.append("  ○ stopped", style="dim")
        if comp.description:
            t.append(f"  — {comp.description[:32]}", style="dim")
        return t

    def _rebuild_options(self, query: str) -> None:
        self._filtered = filter_compartments(self._all, query)
        opt_list = self.query_one("#picker-list", OptionList)
        opt_list.clear_options()
        for comp in self._filtered:
            opt_list.add_option(Option(self._format_option(comp), id=comp.name))
        if self._filtered:
            opt_list.highlighted = 0
        hint = self.query_one("#picker-hint", Static)
        hint.update(
            f"Showing {len(self._filtered)} of {len(self._all)} compartment(s)   •   ↑/↓ navigate   •   Enter launch   •   Esc cancel"
        )

    @on(Input.Changed, "#picker-input")
    def _on_filter_changed(self, event: Input.Changed) -> None:
        self._rebuild_options(event.value)

    @on(Input.Submitted, "#picker-input")
    def _on_input_submitted(self) -> None:
        self._select_highlighted()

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
        elif event.key == "up":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted or 0
            opt_list.highlighted = max(cur - 1, 0)
        elif event.key == "pagedown":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted or 0
            opt_list.highlighted = min(cur + 5, len(self._filtered) - 1)
        elif event.key == "pageup":
            event.stop()
            event.prevent_default()
            cur = opt_list.highlighted or 0
            opt_list.highlighted = max(cur - 5, 0)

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
