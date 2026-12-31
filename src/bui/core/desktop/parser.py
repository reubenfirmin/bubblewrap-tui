"""Pure Freedesktop ``.desktop`` file parser and ``Exec=`` rewriter."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Freedesktop Exec field codes: file/URL codes kept at end, metadata codes stripped
_FILE_URL_CODES = {"%f", "%F", "%u", "%U"}
_STRIPPED_CODES = {"%i", "%c", "%k", "%d", "%D", "%n", "%N", "%v", "%m"}

_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")


from bui.core.model.errors import BuiError


class DesktopEntryError(BuiError):
    """Raised when reading, transforming, or managing a ``.desktop`` entry fails."""


@dataclass
class DesktopEntryInfo:
    """Summary of a host ``.desktop`` file."""

    desktop_id: str  # filename stem, e.g. "google-chrome"
    path: Path
    name: str
    exec_line: str
    icon: str = ""
    comment: str = ""
    categories: list[str] = field(default_factory=list)
    terminal: bool = False
    no_display: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "desktop_id": self.desktop_id,
            "path": str(self.path),
            "name": self.name,
            "exec": self.exec_line,
            "icon": self.icon,
            "comment": self.comment,
            "categories": list(self.categories),
            "terminal": self.terminal,
        }


def parse_desktop_file(path: Path) -> list[tuple[str, list[tuple[str, str]]]]:
    """Parse a ``.desktop`` file preserving section order and exact key casing."""
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise DesktopEntryError(f"Failed to read {path}: {e}") from e

    sections: list[tuple[str, list[tuple[str, str]]]] = []
    current_section: str | None = None
    current_items: list[tuple[str, str]] = []

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            if current_section is not None:
                sections.append((current_section, current_items))
            current_section = line[1:-1].strip()
            current_items = []
        elif "=" in line and current_section is not None:
            key, val = line.split("=", 1)
            current_items.append((key.strip(), val.strip()))

    if current_section is not None:
        sections.append((current_section, current_items))

    return sections


def section_to_dict(items: list[tuple[str, str]]) -> dict[str, str]:
    result: dict[str, str] = {}
    for k, v in items:
        result[k] = v
    return result


def validate_desktop_value(value: str, label: str) -> str:
    """Reject newlines, carriage returns, NULs, and disallowed control chars in .desktop values (#249)."""
    if any(ch in ("\n", "\r", "\x00") or (ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in value):
        raise DesktopEntryError(
            f"Invalid {label} {value!r}: control/newline characters are not allowed"
        )
    return value


def quote_desktop_exec_arg(arg: str) -> str:
    """Quote an argument according to the Freedesktop Desktop Entry Exec spec (#205, #249, #315).

    Applies both layers required by the Freedesktop spec:
    1. Exec double-quoted escaping (``\\`` -> ``\\\\``, ``"`` -> ``\\"``, `` ` `` -> ``\\` ``, ``$`` -> ``\\$``)
    2. Desktop Entry ``string``-value backslash doubling (so every backslash written
       into the ``.desktop`` file survives first-pass string unescaping before Exec parsing).
    """
    validate_desktop_value(arg, "Exec argument")
    if arg in _FILE_URL_CODES:
        return arg
    # Escape literal '%' as '%%' per Freedesktop Desktop Entry specification.
    escaped_pct = arg.replace("%", "%%")
    needs_quote = any(c in escaped_pct for c in ' \t"\'\\><~|&;$*?#()`')
    if not needs_quote and escaped_pct:
        return escaped_pct
    # Layer 1 (Exec double-quote escaping) followed by Layer 2 (.desktop string backslash doubling):
    #   \ -> \\\\, " -> \\", ` -> \\`, $ -> \\$
    escaped = (
        escaped_pct.replace("\\", "\\\\\\\\")
        .replace('"', '\\\\"')
        .replace("`", "\\\\`")
        .replace("$", "\\\\$")
    )
    return f'"{escaped}"'


def rewrite_desktop_exec(
    original_exec: str,
    compartment: str,
    *,
    extra_binds: list[Path] | None = None,
    no_secrets: bool = False,
    secret_names: list[str] | None = None,
    detach: bool = True,
    launcher_bin: str = "bui-launch",
) -> str:
    """Rewrite a ``.desktop`` ``Exec=`` line to run via ``bui-launch``."""
    validate_desktop_value(original_exec, "Exec line")
    validate_desktop_value(compartment, "compartment")
    validate_desktop_value(launcher_bin, "launcher binary")
    if no_secrets and secret_names:
        raise DesktopEntryError("Cannot combine no_secrets with secret_names")
    for bind_path in extra_binds or []:
        validate_desktop_value(str(bind_path), "extra bind path")
    for sec_key in secret_names or []:
        validate_desktop_value(sec_key, "secret key")
    try:
        tokens = shlex.split(original_exec)
    except ValueError as e:
        raise DesktopEntryError(f"Cannot parse Exec line {original_exec!r}: {e}") from e

    if not tokens:
        raise DesktopEntryError("Empty Exec line in .desktop entry")

    cmd_tokens: list[str] = []
    trailing_codes: list[str] = []
    for tok in tokens:
        if tok in _FILE_URL_CODES:
            trailing_codes.append(tok)
        elif tok in _STRIPPED_CODES:
            continue
        else:
            cmd_tokens.append(tok)

    if not cmd_tokens:
        raise DesktopEntryError(f"No executable found in Exec line: {original_exec!r}")

    wrapped: list[str] = [launcher_bin, compartment]
    if detach:
        wrapped.append("--detach")
    if no_secrets:
        wrapped.append("--no-secrets")
    for sec_key in secret_names or []:
        wrapped.extend(["--secret", sec_key])
    for bind_path in extra_binds or []:
        wrapped.extend(["--bind", str(bind_path)])
    wrapped.append("--")
    wrapped.extend(cmd_tokens)
    wrapped.extend(trailing_codes)

    return " ".join(quote_desktop_exec_arg(t) for t in wrapped)


def slugify_desktop_id(value: str) -> str:
    return _SLUG_RE.sub("-", value).strip("-") or "app"
