"""Headless filesystem path autosuggest for host-mount modal inputs (#212)."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rich.text import Text

from bui.core.fileutils import sanitize_terminal_text

MAX_PATH_SUGGESTIONS = 30
_MAX_SCANDIR_ENTRIES = 2000
DEFAULT_PATH_SUGGEST_DEBOUNCE = 0.05


@dataclass(frozen=True)
class PathSuggestion:
    """Single filesystem completion candidate for host mount inputs."""

    display_path: str
    resolved_path: Path
    name: str
    is_dir: bool


def format_path_suggestion(item: PathSuggestion) -> Text:
    """Render a directory/file suggestion with a distinct visual badge (terminal-sanitized, #306)."""
    safe_path = sanitize_terminal_text(item.display_path)
    t = Text()
    if item.is_dir:
        t.append("[dir ] ", style="bold #38BDF8")
        t.append(safe_path, style="bold")
    else:
        t.append("[file] ", style="dim")
        t.append(safe_path)
    return t


def _format_display_path(
    entry_path: Path,
    *,
    is_dir: bool,
    use_tilde: bool,
    home_dir: Path | None,
) -> str:
    raw = str(entry_path)
    if use_tilde and home_dir is not None:
        home_str = str(home_dir)
        if raw == home_str:
            raw = "~"
        elif raw.startswith(home_str + "/"):
            raw = "~" + raw[len(home_str) :]
    if is_dir and not raw.endswith("/"):
        raw += "/"
    return raw


def collect_path_suggestions(
    raw_input: str,
    *,
    home_dir: Path | None = None,
    max_results: int = MAX_PATH_SUGGESTIONS,
) -> tuple[list[PathSuggestion], str | None]:
    """Return ``(suggestions, status_hint)`` for ``raw_input`` without raising on I/O errors.

    Supports ``~`` expansion, partial directory/file prefixes, trailing-slash
    subdirectory drilling, and safe handling of unreadable/missing directories.
    """
    eff_home = home_dir
    if eff_home is None:
        try:
            eff_home = Path.home()
        except RuntimeError:
            eff_home = None

    text = raw_input.strip()
    if not text:
        if eff_home is None or not eff_home.is_dir():
            return [], "Type an absolute host path (e.g. /home/user/project)"
        scan_dir = eff_home
        prefix = ""
        use_tilde = True
    else:
        use_tilde = text == "~" or text.startswith("~/")
        if use_tilde and eff_home is not None:
            expanded_str = str(eff_home) if text == "~" else str(eff_home / text[2:])
            if text.endswith("/") and not expanded_str.endswith("/"):
                expanded_str += "/"
        else:
            expanded_str = text

        if text == "~" and eff_home is not None:
            scan_dir = eff_home
            prefix = ""
        elif expanded_str.endswith("/"):
            scan_dir = Path(expanded_str)
            prefix = ""
        else:
            p = Path(expanded_str)
            scan_dir = p.parent
            prefix = p.name

    try:
        if not scan_dir.exists():
            return [], f"Directory does not exist: {scan_dir}"
        if not scan_dir.is_dir():
            return [], f"Not a directory: {scan_dir}"
    except OSError as e:
        return [], f"Cannot access {scan_dir}: {e.strerror or e}"

    show_hidden = prefix.startswith(".")
    prefix_lower = prefix.lower()
    ranked: list[tuple[int, int, str, PathSuggestion]] = []

    try:
        with os.scandir(scan_dir) as it:
            scanned = 0
            for entry in it:
                scanned += 1
                if scanned > _MAX_SCANDIR_ENTRIES:
                    break
                name = entry.name
                if not show_hidden and name.startswith("."):
                    continue
                if prefix:
                    if name.startswith(prefix):
                        match_rank = 0
                    elif name.lower().startswith(prefix_lower):
                        match_rank = 1
                    elif prefix_lower in name.lower():
                        match_rank = 2
                    else:
                        continue
                else:
                    match_rank = 0

                try:
                    is_dir = entry.is_dir(follow_symlinks=True)
                except OSError:
                    is_dir = False

                entry_path = scan_dir / name
                display = _format_display_path(
                    entry_path,
                    is_dir=is_dir,
                    use_tilde=use_tilde,
                    home_dir=eff_home,
                )
                ranked.append((
                    match_rank,
                    0 if is_dir else 1,
                    name.lower(),
                    PathSuggestion(
                        display_path=display,
                        resolved_path=entry_path,
                        name=name,
                        is_dir=is_dir,
                    ),
                ))
    except PermissionError:
        return [], f"Permission denied reading {scan_dir}"
    except OSError as e:
        return [], f"Cannot read {scan_dir}: {e.strerror or e}"

    ranked.sort(key=lambda item: (item[0], item[1], item[2]))
    suggestions = [item[3] for item in ranked[:max_results]]
    if not suggestions:
        return [], "No matching paths"
    return suggestions, None


class PathSuggestController:
    """Shared debounced background path lookup with stale-result rejection (#212).

    Used by both ``AddMountModal`` and ``NewCompartmentModal`` so typing never
    blocks the UI thread on filesystem scans and slower earlier scans cannot
    overwrite suggestions for newer input.
    """

    def __init__(
        self,
        owner: Any,
        *,
        on_results: Callable[[str, list[PathSuggestion], str | None], None],
        on_invalidate: Callable[[str], None] | None = None,
        home_dir: Path | None = None,
        debounce_seconds: float = DEFAULT_PATH_SUGGEST_DEBOUNCE,
        skip_empty: bool = False,
        collector: Callable[..., tuple[list[PathSuggestion], str | None]] | None = None,
    ) -> None:
        self._owner = owner
        self._on_results = on_results
        self._on_invalidate = on_invalidate
        self._home_dir = home_dir
        self._debounce_seconds = max(0.0, float(debounce_seconds))
        self._skip_empty = skip_empty
        self._collector = collector
        self._generation: int = 0
        self._latest_query: str = ""
        self._rendered_query: str | None = None
        self._has_requested: bool = False
        self._timer: Any = None

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def rendered_query(self) -> str | None:
        return self._rendered_query

    def is_current(self, raw_text: str) -> bool:
        """Return True iff the currently displayed suggestions belong to ``raw_text`` (#212)."""
        return self._rendered_query is not None and self._rendered_query == raw_text

    def cancel(self) -> None:
        """Invalidate any pending debounce timer and in-flight worker results."""
        self._generation += 1
        self._rendered_query = None
        if self._timer is not None:
            try:
                self._timer.stop()
            except Exception:
                pass
            self._timer = None

    def request(self, raw_text: str, *, immediate: bool = False) -> None:
        """Schedule a debounced (or immediate) background scan for ``raw_text``."""
        if not immediate and self._has_requested and raw_text == self._latest_query:
            return
        self._has_requested = True
        self._latest_query = raw_text
        self._rendered_query = None
        self._generation += 1
        gen = self._generation
        if self._timer is not None:
            try:
                self._timer.stop()
            except Exception:
                pass
            self._timer = None

        if self._skip_empty and not raw_text.strip():
            self._rendered_query = raw_text
            self._on_results(raw_text, [], None)
            return

        # Immediately invalidate stale options from any prior query so Tab, click,
        # or keyboard selection can never apply an outdated path while scanning (#212).
        if self._on_invalidate is not None:
            self._on_invalidate(raw_text)

        if immediate or self._debounce_seconds <= 0:
            self._start_scan(gen, raw_text)
            return

        self._timer = self._owner.set_timer(
            self._debounce_seconds,
            lambda: self._fire_timer(gen, raw_text),
        )

    def _fire_timer(self, gen: int, raw_text: str) -> None:
        self._timer = None
        if gen != self._generation or not getattr(self._owner, "is_mounted", True):
            return
        self._start_scan(gen, raw_text)

    def _start_scan(self, gen: int, raw_text: str) -> None:
        fn = self._collector if self._collector is not None else collect_path_suggestions
        home_dir = self._home_dir
        group = f"path-suggest-{id(self)}"

        def _worker() -> None:
            suggestions, hint = fn(raw_text, home_dir=home_dir)
            if gen != self._generation:
                return
            try:
                self._owner.app.call_from_thread(self._deliver, gen, raw_text, suggestions, hint)
            except RuntimeError:
                pass

        self._owner.run_worker(_worker, thread=True, exclusive=False, group=group)

    def _deliver(
        self,
        gen: int,
        raw_text: str,
        suggestions: list[PathSuggestion],
        hint: str | None,
    ) -> None:
        if gen != self._generation or not getattr(self._owner, "is_mounted", False):
            return
        self._rendered_query = raw_text
        self._on_results(raw_text, suggestions, hint)
